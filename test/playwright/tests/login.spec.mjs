import {historyRow, isAPI, mockTest as test} from "../helpers/mock.mjs";
import {expect} from "@playwright/test";
import {login} from "../helpers/auth.mjs";

// Every reply of the controller is mocked: a failed login would count for the
// address of the browser, and the server under test trusts nobody.
const PASSWORD = "right";
const HINT = "The name <b>rspamd.example.com</b> is not known, add it to allowed_origins";

function unauthorized(hint) {
    return {json: {error: "Unauthorized", ...(hint ? {hint: hint} : {})}, status: 401};
}

function success(name, fields = {}) {
    const replies = {
        "actions": [
            {action: "reject", value: 15},
            {action: "rewrite subject", value: 8},
            {action: "add header", value: 6},
            {action: "greylist", value: 4},
        ],
        "auth": {auth: "ok", read_only: false, version: "1.0"},
        "errors": [{message: "An error", module: "test", pid: 1, ts: 1700000000, type: "main"}],
        "getmap": "example.com\n",
        "history": {rows: [historyRow({})], version: 2},
        "maps": [{description: "A map", editable: true, loaded: true, map: 1, type: "file", uri: "/a.map"}],
        "plugins/fuzzy/storages": {storages: {}},
        "stat": {config_id: "test", read_only: false, scan_times: [], scanned: 0, uptime: 60, version: "1.0"},
        "symbols": [{group: "test", rules: [{description: "", symbol: "TEST_SYMBOL", weight: 1}]}],
    };
    return {json: {...replies, ...fields}[name] ?? {}};
}

// Name of a neighbour and of the endpoint in a path like "node/savemap"
function splitName(name) {
    return (/^(?:(\w+)\/(?=\w+$))?(.*)$/).exec(name).slice(1);
}

// Count how often the dialog is shown
async function countDialogs(page) {
    await page.addInitScript(() => {
        window.dialogs = 0;
        document.addEventListener("show.bs.modal", (e) => {
            if (e.target.id === "connectDialog") window.dialogs++;
        });
    });
    return () => page.evaluate(() => window.dialogs);
}

async function expectOpenUI(page) {
    await expect(page.locator("#navBar")).not.toHaveClass(/d-none/, {timeout: 30000});
}

// Bootstrap ignores a request to hide the dialog until it is completely shown,
// which is when the input gets the focus
async function expectDialog(page) {
    await expect(page.locator("#connectPassword")).toBeFocused();
    await expect(page.locator("#connectDialog")).toBeVisible();
}

async function submit(page, password) {
    await expectDialog(page);
    await page.locator("#connectPassword").fill(password);
    await page.locator("#connectButton").click();
}

test("The login dialog explains why a password is needed or refused", async ({page, mockReplies}) => {
    let throttled = false;
    const requests = mockReplies(isAPI, ({name, password}) => {
        if (throttled) return {json: {error: "Too many authentication failures"}, status: 429};
        if (password === PASSWORD) return success(name);
        return unauthorized(name === "stat" ? HINT : "");
    });
    const hint = page.locator("#authHint");
    const wrongPassword = page.locator("#authUnauthorizedFeedback");

    await page.goto("/");
    await expect(page.locator("#connectDialog")).toBeVisible();
    await expect(hint).toHaveText(HINT);
    await expect(hint.locator("b")).toHaveCount(0);
    await expect(page.locator("#connectClose")).toBeHidden();
    await expect(wrongPassword).toBeHidden();

    // The hint stays, although the reply to the password does not repeat it
    await submit(page, "wrong");
    await expect(wrongPassword).toBeVisible();
    await expect(page.locator("#connectPassword")).toHaveClass(/\bis-invalid\b/);
    await expect(hint).toHaveText(HINT);
    await page.locator("#connectPassword").fill("r");
    await expect(wrongPassword).toBeHidden();

    await submit(page, "\u00e4");
    await expect(page.locator("#authInvalidCharFeedback")).toBeVisible();

    throttled = true;
    await submit(page, PASSWORD);
    await expect(hint).toHaveText("Too many failed logins. Wait a minute and try again.");
    await expect(wrongPassword).toBeHidden();

    throttled = false;
    await submit(page, PASSWORD);
    await expectOpenUI(page);
    await expect(page.locator("#connectDialog")).toBeHidden();
    expect(requests.filter((r) => r.name === "auth" && r.method !== "GET")).toEqual([]);
});

test("The login dialog tells about throttling at once", async ({page, mockReplies}) => {
    mockReplies(isAPI, () => ({status: 429}));
    await page.goto("/");
    await expect(page.locator("#authHint")).toHaveText("Too many failed logins. Wait a minute and try again.");
});

test("Neighbours that want a password open the dialog once", async ({page, baseURL, mockReplies}) => {
    const neighbours = Object.fromEntries(["main", "node1", "node2"].map((name) => [name, {
        host: "127.0.0.1",
        url: `${baseURL}/${name}/`,
    }]));
    // The main server trusts the address and does not look at the password
    const requests = mockReplies(isAPI, ({name, password}) => {
        const [, node, endpoint] = (/^(?:(\w+?\d?)\/(?=\w+$))?(.*)$/).exec(name);
        if (node?.startsWith("node") && password !== PASSWORD) return unauthorized(HINT);
        return success(endpoint, {neighbours});
    });
    const dialogs = await countDialogs(page);
    const dialog = page.locator("#connectDialog");
    const rows = page.locator("#clusterTable tbody tr[data-server]");

    await page.goto("/");
    await expectDialog(page);
    await expect(page.locator("#authHint")).toHaveText(new RegExp(`^node[12] > ${HINT}$`));
    await expectOpenUI(page);
    await expect(rows).toHaveCount(4);

    // The main server works without a password, so the dialog can be closed and
    // a refresh does not open it again
    await dialog.getByRole("button", {name: "Close"}).click();
    await expect(dialog).toBeHidden();
    const refused = requests.filter((r) => r.status === 401).length;
    await expect(page.locator("#refresh")).toBeEnabled();
    await page.locator("#refresh").click();
    await expect.poll(() => requests.filter((r) => r.status === 401).length).toBeGreaterThanOrEqual(refused + 2);
    expect(await dialogs()).toBe(1);

    // Disconnect starts a new session
    await page.locator("#disconnect").click();
    await expect(dialog).toBeVisible();
    await expect.poll(dialogs).toBe(2);

    // The password is checked by the server that wants it
    await submit(page, "wrong");
    await expect(page.locator("#authUnauthorizedFeedback")).toBeVisible();
    await submit(page, PASSWORD);
    await expect(dialog).toBeHidden();

    // The current tab is loaded again, with the password
    function session() {
        return requests.slice(requests.findIndex((r) => r.password === PASSWORD));
    }
    await expect.poll(() => ["node1/stat", "node2/stat"].filter((name) => !session().some((r) => r.name === name)))
        .toEqual([]);
    await expect(rows.and(page.locator(".success"))).toHaveCount(4);
    expect(session().filter((r) => r.password !== PASSWORD || r.status !== 200)).toEqual([]);
    expect(await dialogs()).toBe(2);
});

test("The password is sent to the server that has refused, whatever its name is", async ({page, baseURL, mockReplies}) => {
    // The WebUI itself calls the server of the page "local"
    const neighbours = {
        local: {host: "127.0.0.1", url: `${baseURL}/node/`},
        main: {host: "127.0.0.1", url: `${baseURL}/`},
    };
    // The server of the page trusts the address and does not look at the password
    const requests = mockReplies(isAPI, ({name, password}) => {
        const [, node, endpoint] = (/^(node\/)?(.*)$/).exec(name);
        if (node && password !== PASSWORD) return unauthorized(HINT);
        return success(endpoint, {neighbours});
    });
    const dialog = page.locator("#connectDialog");

    await page.goto("/");
    await expectDialog(page);
    await expect(page.locator("#authHint")).toHaveText(`local > ${HINT}`);
    await submit(page, "wrong");
    await expect(page.locator("#authUnauthorizedFeedback")).toBeVisible();
    await submit(page, PASSWORD);
    await expect(dialog).toBeHidden();
    await expect(page.locator("#clusterTable tbody tr[data-server].success")).toHaveCount(3);
    expect(requests.filter((r) => r.method === "POST").map((r) => [r.name, r.password]))
        .toEqual([["node/auth", "wrong"], ["node/auth", PASSWORD]]);
});

test("A refused change opens the dialog above the map editor", async ({page, mockReplies}) => {
    // As behind a proxy that hides the name of the server: only POST has an Origin
    const saved = [];
    mockReplies(isAPI, ({body, method, name, password}) => {
        if (method === "POST" && password !== PASSWORD) return unauthorized(HINT);
        if (name === "savemap") saved.push(body);
        return success(name);
    });
    const dialogs = await countDialogs(page);
    const dialog = page.locator("#connectDialog");

    await page.goto("/#configuration");
    await page.locator("#listMaps .map-link").click();
    const editor = page.locator("#editor");
    await editor.click();
    await page.keyboard.type("example.org\n");
    const text = await editor.textContent();
    await page.locator("#modalSave").click();
    await expect(dialog).toBeVisible();
    await expect(page.locator("#authHint")).toHaveText(`local > ${HINT}`);

    // GET is permitted without a password, which must not make a wrong one right
    await submit(page, "wrong");
    await expect(page.locator("#authUnauthorizedFeedback")).toBeVisible();
    await submit(page, PASSWORD);
    await expect(dialog).toBeHidden();

    // Nothing that was typed is lost
    await expect(editor).toHaveText(text);
    await page.locator("#modalSave").click();
    await expect(page.locator("#modalDialog")).toBeHidden();
    expect(saved).toEqual([text]);
    expect(await dialogs()).toBe(1);
});

const edits = [{
    button: "#saveActionsBtn",
    input: "#actionsFormField .mb-3:last-child input",
    name: "saveactions",
    saved: [19, 8, 6, 4],
    source: "actions",
    tab: "configuration",
}, {
    button: "#save-alert button:not([data-save])",
    input: "#_sym_TEST_SYMBOL",
    name: "savesymbols",
    saved: [{name: "TEST_SYMBOL", value: 19}],
    source: "symbols",
    tab: "symbols",
}];

for (const {button, input, name, saved, source, tab} of edits) {
    // As above, or the address of the client is not trusted any more: then the
    // request for the neighbours, which goes first, is refused too
    for (const methods of [["POST"], ["GET", "POST"]]) {
        test(`Changed ${source} are kept after a login: ${methods} refused`, async ({page, mockReplies}) => {
            let changed = false;
            const requests = mockReplies(isAPI, (request) => {
                if (changed && methods.includes(request.method) && request.password !== PASSWORD) {
                    return unauthorized(HINT);
                }
                return success(request.name);
            });

            await page.goto(`/#${tab}`);
            await page.locator(input).fill("19");
            await page.locator(input).blur();
            changed = true;
            await page.locator(button).click();
            await submit(page, PASSWORD);
            await expect(page.locator("#connectDialog")).toBeHidden();
            await expect.poll(() => requests.some((r) => r.name === "auth" && r.method === "GET" && r.password))
                .toBe(true);

            // The same change can be saved now, although the page is not loaded again
            await expect(page.locator(input)).toHaveValue("19");
            await page.locator(button).click();
            await expect.poll(() => requests.filter((r) => r.name === name).map((r) => [r.status, JSON.parse(r.body)]))
                .toEqual([...(methods.includes("GET") ? [] : [[401, saved]]), [200, saved]]);
            await expect(page.locator(input)).toHaveValue("19");
            expect(requests.filter((r) => r.name === source)).toHaveLength(1);
        });
    }
}

test("A change that one server has refused can be sent again after a login", async ({page, baseURL, mockReplies}) => {
    const neighbours = Object.fromEntries(["main", "node"].map((name) => [name, {
        host: "127.0.0.1",
        url: `${baseURL}/${name}/`,
    }]));
    const requests = mockReplies(isAPI, ({method, name, password}) => {
        const [node, endpoint] = splitName(name);
        if (node !== "node" && method === "POST" && password !== PASSWORD) return unauthorized(HINT);
        return success(endpoint, {neighbours});
    });
    function saves(name) {
        return ["main", "node"].map((node) => requests.filter((r) => r.name === `${node}/${name}`).map((r) => r.status));
    }
    const input = page.locator("#_sym_TEST_SYMBOL");
    const save = page.locator("#save-alert button:not([data-save])");
    const editor = page.locator("#editor");

    await page.goto("/#symbols");
    await input.fill("19");
    await input.blur();
    await save.click();
    await submit(page, PASSWORD);
    await expect(page.locator("#connectDialog")).toBeHidden();
    await expect(input).toHaveValue("19");
    await save.click();
    await expect(page.locator("#save-alert")).toBeHidden();
    expect(saves("savesymbols")).toEqual([[401, 200], [200, 200]]);

    await page.evaluate(() => sessionStorage.clear());
    await page.goto("/#configuration");
    await page.reload();
    await page.locator("#listMaps .map-link").click();
    await editor.click();
    await page.keyboard.type("example.org\n");
    const text = await editor.textContent();
    await page.locator("#modalSaveAll").click();
    await submit(page, PASSWORD);
    await expect(page.locator("#connectDialog")).toBeHidden();
    await expect(editor).toHaveText(text);
    await page.locator("#modalSaveAll").click();
    await expect(page.locator("#modalDialog")).toBeHidden();
    expect(saves("savemap")).toEqual([[401, 200], [200, 200]]);
});

test("A slow server does not delay the reload after a login", async ({page, baseURL, mockReplies}) => {
    const neighbours = Object.fromEntries(["main", "node", "slow"].map((name) => [name, {
        host: "127.0.0.1",
        url: `${baseURL}/${name}/`,
    }]));
    let reply = null;
    const slow = new Promise((resolve) => { reply = resolve; });
    const requests = mockReplies(isAPI, async ({name, password}) => {
        const [node, endpoint] = splitName(name);
        if (node === "node" && password !== PASSWORD) return unauthorized(HINT);
        if (name === "slow/auth" && password === PASSWORD) await slow;
        return success(endpoint, {neighbours});
    });
    function loads() {
        return requests.filter((r) => r.name === "actions").length;
    }
    const input = page.locator("#actionsFormField .mb-3:last-child input");

    await page.goto("/#configuration");
    await expectOpenUI(page);
    await expect.poll(loads).toBe(1);
    await submit(page, PASSWORD);
    await expect(page.locator("#connectDialog")).toBeHidden();
    await expect.poll(loads).toBe(2);
    await expect(input).toHaveValue("15");
    await input.fill("19");

    // The menu of servers is made when the last one has replied
    const node = page.locator('#selSrv option[value="node"]');
    await expect(node).toBeDisabled();
    reply();
    await expect(node).toBeEnabled();
    await expect(input).toHaveValue("19");
    expect(loads()).toBe(2);
});

test("Each refused change offers a login", async ({page, mockReplies}) => {
    mockReplies(isAPI, ({method, name, password}) => {
        if (method === "POST" && password !== PASSWORD) return unauthorized(HINT);
        return success(name);
    });
    const dialogs = await countDialogs(page);
    const dialog = page.locator("#connectDialog");

    await page.goto("/#configuration");
    for (const count of [1, 2]) {
        await expect(page.locator("#actionsFormField input").first()).toHaveValue(/\d/);
        await page.locator("#saveActionsBtn").click();
        await expectDialog(page);
        expect(await dialogs()).toBe(count);
        await dialog.getByRole("button", {name: "Close"}).click();
        await expect(dialog).toBeHidden();
    }
});

test("The history is still there when it could not be deleted", async ({page, mockReplies}) => {
    const requests = mockReplies(isAPI, ({method, name, password}) => {
        if (method === "POST" && password !== PASSWORD) return unauthorized(HINT);
        return success(name);
    });
    const rows = ["#historyTable_history", "#errorsLog"].map((table) => page.locator(`${table} .tabulator-row`));
    page.on("dialog", (question) => question.accept());

    await page.goto("/#history");
    for (const row of rows) await expect(row).toHaveCount(1);
    await page.locator("#resetHistory").click();
    await submit(page, PASSWORD);
    await expect(page.locator("#connectDialog")).toBeHidden();
    for (const row of rows) await expect(row).toHaveCount(1);

    // It is loaded again when it has been deleted
    await page.locator("#resetHistory").click();
    await expect.poll(() => ["historyreset", "history", "errors"]
        .map((name) => requests.filter((r) => r.name === name).map((r) => r.status)))
        .toEqual([[401, 200], [200, 200], [200, 200]]);
    for (const row of rows) await expect(row).toHaveCount(1);
});

test("The UI opens when the neighbours cannot be read", async ({page, mockReplies}) => {
    mockReplies(isAPI, ({name}) => ((name === "neighbours")
        ? {json: {error: "Bad gateway"}, status: 502}
        : success(name)));

    await page.goto("/#symbols");
    await expect(page.locator("#_sym_TEST_SYMBOL")).toHaveValue("1.00");
    await expect(page.locator("#selSrv")).toHaveValue("All SERVERS");
});

test("The controls work again after the neighbours could not be read", async ({page, mockReplies}) => {
    let failed = false;
    mockReplies(isAPI, ({name}) => ((failed && name === "neighbours")
        ? {json: {error: "Bad gateway"}, status: 502}
        : success(name)));

    await page.goto("/#symbols");
    const input = page.locator("#_sym_TEST_SYMBOL");
    const save = page.locator("#save-alert button:not([data-save])");
    await input.fill("19");
    await input.blur();
    failed = true;
    await save.click();
    await expect(page.locator(".notification-area .alert-danger", {hasText: "Cannot receive neighbours data"})).toBeVisible();
    await expect(save).toBeEnabled();
    failed = false;
    await save.click();
    await expect(page.locator("#save-alert")).toBeHidden();

    await page.locator("#history_nav").click();
    await expect(page.locator("#historyTable_history .tabulator-row")).toHaveCount(1);
    const update = page.locator("#updateHistory");
    await expect(update).toBeEnabled();
    failed = true;
    await update.click();
    await expect(page.locator("#error-count")).toHaveText("2");
    await expect(update).toBeEnabled();
});

test("The current tab is loaded again after a new connection without a password", async ({page, mockReplies}) => {
    const requests = mockReplies(isAPI, ({name}) => success(name));

    await page.goto("/#configuration");
    await expect(page.locator("#listMaps .map-link")).toHaveCount(1);
    await expect(page.locator("#disconnect")).not.toHaveAttribute("disabled");
    await page.locator("#disconnect").click();
    await expect.poll(() => requests.filter((r) => r.name === "maps").length).toBe(2);
    await expect(page.locator("#listMaps .map-link")).toHaveCount(1);
});

test("A login with the read-only password drops what cannot be saved", async ({page, mockReplies}) => {
    mockReplies(isAPI, ({method, name, password}) => {
        if (method === "POST" && password !== PASSWORD) return unauthorized(HINT);
        return success(name, {auth: {auth: "ok", read_only: true}});
    });

    await page.goto("/#symbols");
    const input = page.locator("#_sym_TEST_SYMBOL");
    await input.fill("19");
    await input.blur();
    await page.locator("#save-alert button:not([data-save])").click();
    await submit(page, PASSWORD);
    await expect(input).toBeDisabled();
    await expect(input).toHaveValue("1.00");
    await expect(page.locator("#save-alert")).toBeHidden();
});

test("A session with a password is not interrupted", async ({page, mockReplies}, testInfo) => {
    // The read-only password cannot save, and the password may have been changed
    const {readOnlyPassword} = testInfo.project.use.rspamdPasswords;
    let changed = false;
    const requests = mockReplies(isAPI, ({name, password}) => {
        if (changed || password !== readOnlyPassword || name === "savemap") return unauthorized(HINT);
        return success(name, {auth: {auth: "ok", read_only: true}});
    });
    const dialogs = await countDialogs(page);

    await login(page, readOnlyPassword);
    await expectOpenUI(page);
    await expect(page.locator("#connectDialog")).toBeHidden();
    await page.evaluate(() => new Promise((resolve) => {
        // eslint-disable-next-line no-undef
        require(["app/common"], (common) => common.query("savemap", {complete: resolve, method: "POST"}));
    }));
    await expect(page.locator(".notification-area .alert-danger", {hasText: "Authentication failed"})).toBeVisible();

    // Nothing else may be refused: the last request of the current tab is this one
    await expect.poll(() => requests.map((r) => r.name)).toContain("plugins/fuzzy/status");
    changed = true;
    await expect(page.locator("#symbols_nav")).not.toHaveAttribute("disabled");
    await page.locator("#symbols_nav").click();
    await expect.poll(() => requests.filter((r) => r.status === 401 && r.password).map((r) => r.name))
        .toEqual(["savemap", "symbols"]);
    await expect(page.locator("#error-count")).toHaveText("2");
    expect(await dialogs()).toBe(1);
});
