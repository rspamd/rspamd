import {isAPI, mockTest as test} from "../helpers/mock.mjs";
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
        "actions": [{action: "reject", value: 15}],
        "auth": {auth: "ok", read_only: false, version: "1.0"},
        "getmap": "example.com\n",
        "maps": [{description: "A map", editable: true, loaded: true, map: 1, type: "file", uri: "/a.map"}],
        "plugins/fuzzy/storages": {storages: {}},
        "stat": {config_id: "test", read_only: false, scan_times: [], scanned: 0, uptime: 60, version: "1.0"},
    };
    return {json: {...replies, ...fields}[name] ?? {}};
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

    changed = true;
    await expect(page.locator("#symbols_nav")).not.toHaveAttribute("disabled");
    await page.locator("#symbols_nav").click();
    await expect.poll(() => requests.filter((r) => r.status === 401 && r.password).map((r) => r.name))
        .toEqual(["savemap", "symbols"]);
    await expect(page.locator("#error-count")).toHaveText("2");
    expect(await dialogs()).toBe(1);
});
