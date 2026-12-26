import {expect, test} from "@playwright/test";
import {fulfillJSON, historyRow, isAPI, mockTest} from "../helpers/mock.mjs";
import {loginAndWait, openScanTab} from "../helpers/auth.mjs";
import {Buffer} from "node:buffer";
import {clickWhileScrolling} from "../helpers/click.mjs";

// Strings of a message, a file name, Redis or a neighbour must be shown as
// text. Every payload is an image that fails to load without a request and then
// sets window.xss. Each test checks that the payload is readable in the page as
// well, so that it cannot pass because nothing has been rendered.
const IMG_SRC = "data:,";

function payload(name) {
    return `<img src=${IMG_SRC} onerror=window.xss='${name}'>`;
}

async function expectNoScript(page) {
    await expect(page.locator(`img[src="${IMG_SRC}"]`)).toHaveCount(0);
    expect(await page.evaluate(() => window.xss ?? null)).toBeNull();
}

function rowById(page, table, id) {
    return page.locator(`${table} .tabulator-row`)
        .filter({has: page.locator('.tabulator-cell[tabulator-field="id"]', {hasText: id})});
}

function cell(row, field) {
    return row.locator(`.tabulator-cell[tabulator-field="${field}"]`);
}

// Symbols and other collapsed columns are in the detail row
async function expandRow(row) {
    const details = row.locator(".tabulator-responsive-collapse");
    if (!(await details.isVisible())) await cell(row, "id").click();
    await expect(details).toBeVisible();
    return details;
}

// The table moves the cell to the detail row some time after the resize, and
// that closes the row again. A table that has just been made can miss a resize,
// and only another width is a new one.
async function shrinkPage(page, wideCell) {
    let width = 630;
    await expect(wideCell).toBeVisible();
    await expect(async () => {
        width -= 10;
        await page.setViewportSize({width: width, height: 900});
        await expect(wideCell).toBeHidden({timeout: 1000});
    }).toPass({timeout: 10000});
}

mockTest("The reason of a reply is shown as text in an alert", async ({page, mockReplies}, testInfo) => {
    let reply = {reason: payload("phrase"), status: 204};
    mockReplies(/\/learnspam$/, () => reply);
    await openScanTab(page, testInfo);
    await page.locator("#scanMsgSource").fill("Subject: test\n\ntext\n");
    const learnBtn = page.locator('#scan button[data-upload="learnspam"]');
    await learnBtn.click();
    const alert = page.locator(".notification-area .alert-info");
    await expect(alert).toHaveText(payload("phrase"));
    await expectNoScript(page);

    // The rest of the alert is unchanged
    await expect(alert).toHaveClass("alert alert-info alert-dismissible fade in show");
    await alert.locator("button.btn-close[title='Dismiss']").click();
    await expect(alert).toHaveCount(0);

    for (const field of ["phrase", "error"]) {
        reply = {reason: payload("phrase"), status: 500};
        if (field === "error") reply.json = {error: payload("error")};
        await learnBtn.click();
        await expect(page.locator(".notification-area .alert-danger", {hasText: `HTTP 500: ${payload(field)}`}))
            .toBeVisible();
        await expectNoScript(page);
    }
});

test.describe("Strings from outside are shown as text", () => {
    test("Message-ID of a learned message in an alert", async ({page}, testInfo) => {
        await openScanTab(page, testInfo);

        // The body is too short to be learned, and the reply says so with the
        // Message-ID. The parser would drop spaces and parentheses.
        const msgId = `a><img/src='${IMG_SRC}'onerror='window.xss=1'`;
        await page.locator("#scanMsgSource").fill(`Message-ID: <${msgId}>\nSubject: test\n\nshort text\n`);
        const [reply] = await Promise.all([
            page.waitForResponse("**/learnspam"),
            page.locator('#scan button[data-upload="learnspam"]').click(),
        ]);
        test.skip(reply.status() === 404, "Bayes classifier has no Redis server in the configuration");

        await expect(page.locator(".notification-area .alert", {hasText: msgId})).toBeVisible();
        await expectNoScript(page);
    });

    test("name of a scanned file", async ({page}, testInfo) => {
        // Not a real scan, because scan.spec counts the messages of the server
        await fulfillJSON(page, "**/checkv2", {
            "action": "no action",
            "message-id": "file@example.com",
            "required_score": 15,
            "score": 1.5,
            "symbols": {},
            "time_real": 0.1,
        });
        await openScanTab(page, testInfo);

        const name = `S=1,${payload("file")}.eml`;
        await page.locator("#formFile").setInputFiles({
            name: name,
            mimeType: "message/rfc822",
            buffer: Buffer.from("Message-ID: <file@example.com>\nSubject: test\n\nTest body\n"),
        });
        const scanBtn = page.locator('#scan button[data-upload="checkv2"]');
        await expect(scanBtn).toBeEnabled();
        await scanBtn.click();

        const row = page.locator("#historyTable_scan .tabulator-row");
        await expect(cell(row, "file")).toHaveText(name);
        await expectNoScript(page);

        // Both filters still find the name as it is displayed
        const filters = [
            page.locator('#historyTable_scan .tabulator-col[tabulator-field="file"] .tabulator-header-filter input'),
            page.locator("#filter_scan"),
        ];
        for (const filter of filters) {
            await filter.pressSequentially("no-such-file");
            await expect(row).toHaveCount(0);
            await filter.clear();
            await filter.pressSequentially("S=1,<img");
            await expect(row).toHaveCount(1);
            await filter.clear();
            await filter.press("Backspace"); // Tabulator listens to keys only
        }
    });

    test("history rows with lists instead of plain values", async ({page}, testInfo) => {
        await fulfillJSON(page, /\/history\?/, {
            rows: [
                historyRow({"message-id": "good@example.com", "unix_time": 1700000009}),
                historyRow({
                    "action": [payload("action")],
                    "message-id": "bad@example.com",
                    "passthrough_module": [payload("module")],
                    "required_score": [payload("required_score")],
                    "subject": [payload("subject")],
                    "symbols": {
                        TEST_SYMBOL: {
                            description: [payload("description")],
                            name: [payload("name")],
                            options: [[payload("option")]],
                            score: [payload("symbol_score")],
                        },
                    },
                    "user": [payload("user")],
                }),
            ],
            version: 2,
        });
        await loginAndWait(page, testInfo);
        await page.locator("#history_nav").click();

        const table = "#historyTable_history";
        await expect(page.locator(`${table} .tabulator-row`)).toHaveCount(2);
        await expectNoScript(page);

        // A list is displayed as JSON
        const bad = rowById(page, table, "bad@example.com");
        await expect(cell(bad, "action")).toHaveText(`["${payload("action")}"]`);
        await expect(cell(bad, "passthrough_module")).toHaveText(`["${payload("module")}"]`);
        await expect(cell(bad, "score")).toHaveText("6.50 / NaN");
        await expect(cell(bad, "subject")).toHaveText(`["${payload("subject")}"]`);
        await expect(cell(bad, "user")).toHaveText(`["${payload("user")}"]`);
        const details = await expandRow(bad);
        for (const name of ["description", "name", "option"]) {
            await expect(details).toContainText(payload(name));
        }
        await expect(details).toContainText("(NaN)");

        // A narrow window moves more columns to the detail row, which Tabulator
        // renders in another way
        await shrinkPage(page, cell(bad, "subject"));
        await expect(await expandRow(bad)).toContainText(payload("subject"));
        await expectNoScript(page);

        // A well-formed row looks as it always did
        const good = rowById(page, table, "good@example.com");
        await expect(cell(good, "action").locator(".badge.text-bg-warning")).toHaveText("add header");
        await expect(cell(good, "score").locator("span.text-success")).toHaveText("6.50 / 15");
        await expect(cell(good, "size")).toHaveText("5.96 KiB");
        await expect(cell(good, "time_real")).toHaveText("0.227");
        await expect(cell(good, "rcpt_mime_short")).toHaveText("rcpt@example.com");
        await expect(await expandRow(good)).toContainText(/TEST_SYMBOL\s+\(6\.5\)\s+\[an option\]/);
    });

    test("fuzzy hashes, which are copied and sent unchanged", async ({page}, testInfo) => {
        // The header of a scan reply is a list, and details can follow a hash, so
        // there is neither a comma nor a space in the hash
        const src = `'${IMG_SRC.replace(",", "&#44;")}'`;
        const hash = `abcdef0123'><img/src=${src}onerror='window.xss="hash"'>`;
        const symbols = {FUZZY_DENIED: {name: "FUZZY_DENIED", options: [`1:${hash.substring(0, 10)}:1.00:txt`], score: 6.5}};
        await fulfillJSON(page, /\/history\?/, {rows: [historyRow({fuzzy_hashes: [hash], symbols: symbols})], version: 2});
        await fulfillJSON(page, "**/checkv2", {
            "action": "add header",
            "message-id": "row@example.com",
            "milter": {add_headers: {"X-Rspamd-Fuzzy": {order: 0, value: `0123456789, ${hash} (rule=${payload("rule")})`}}},
            "required_score": 15,
            "score": 6.5,
            "symbols": symbols,
        });
        await openScanTab(page, testInfo);
        // Record the calls: the test must not contact the external host
        await page.evaluate(() => {
            window.sent = [];
            window.open = (url) => window.sent.push(url);
            Object.defineProperty(navigator, "clipboard", {
                value: {writeText: (text) => Promise.resolve(window.sent.push(text))}
            });
        });

        async function expectUnchanged(details) {
            await expect(details).toContainText("FUZZY_DENIED");
            await expectNoScript(page);
            // The text for a search in the page
            await expect(details.locator(".visually-hidden")).toHaveText(hash);
            await clickWhileScrolling(details.locator("button.fuzzy-copy"));
            await clickWhileScrolling(details.locator("button.fuzzy-delist"));
            expect(await page.evaluate(() => window.sent.splice(0))).toEqual([
                hash, `https://bl.rspamd.com/removal?type=fuzzy&hash=${encodeURIComponent(hash)}`
            ]);
            await expectNoScript(page);
        }

        await page.locator("#scanMsgSource").fill("Subject: test\n\ntext\n");
        await page.locator('#scan button[data-upload="checkv2"]').click();
        // The table of the scans opens its first row itself
        await expectUnchanged(page.locator("#historyTable_scan .tabulator-responsive-collapse"));
        await clickWhileScrolling(page.locator("#history_nav"));
        await expectUnchanged(await expandRow(rowById(page, "#historyTable_history", "row@example.com")));
    });

    test("history rows that do not fit do not break the table", async ({page}, testInfo) => {
        await fulfillJSON(page, /\/history\?/, {
            rows: [
                historyRow({"message-id": "good@example.com", "unix_time": 1700000009}),
                historyRow({
                    "message-id": "numbers@example.com",
                    "score": payload("score"),
                    "size": payload("size"),
                    "time_real": payload("time_real"),
                    "unix_time": payload("unix_time"),
                }),
                historyRow({
                    "message-id": "symbols@example.com",
                    "symbols": {[payload("key")]: null, OPTIONS: {name: "OPTIONS", options: payload("options"), score: 1}},
                }),
                historyRow({
                    "fuzzy_hashes": payload("fuzzy_hashes"),
                    "message-id": "lists@example.com",
                    "rcpt_mime": payload("rcpt_mime"),
                    "rcpt_smtp": {address: payload("rcpt_smtp")},
                    "symbols": payload("symbols"),
                }),
                // String() and Number() throw on such an object
                historyRow({
                    "fuzzy_hashes": ["valueOf"],
                    "message-id": "objects@example.com",
                    "score": {toString: 1, valueOf: 1},
                    "subject": {toString: 1, valueOf: 1},
                }),
                {"message-id": "missing@example.com"},
                null,
                payload("row"),
            ],
            version: 2,
        });
        await loginAndWait(page, testInfo);
        await page.locator("#history_nav").click();

        const table = "#historyTable_history";
        await expect(page.locator(`${table} .tabulator-row`)).toHaveCount(6);
        await expect(cell(rowById(page, table, "good@example.com"), "score")).toHaveText("6.50 / 15");
        await expect(cell(rowById(page, table, "objects@example.com"), "subject")).toHaveText('{"toString":1,"valueOf":1}');

        const numbers = rowById(page, table, "numbers@example.com");
        await expect(cell(numbers, "score")).toHaveText("NaN / 15");
        await expect(cell(numbers, "size")).toHaveText("NaN");

        const rcpt = cell(rowById(page, table, "lists@example.com"), "rcpt_mime_short");
        await expect(rcpt).toContainText(payload("rcpt_mime"));
        await expect(rcpt).toContainText(payload("rcpt_smtp"));

        const symbols = await expandRow(rowById(page, table, "symbols@example.com"));
        await expect(symbols).toContainText(payload("key"));
        await expect(symbols).toContainText(`OPTIONS (1) [${payload("options")}]`);
        await expectNoScript(page);
    });

    test("rows of the legacy history", async ({page}, testInfo) => {
        await fulfillJSON(page, /\/history\?/, [
            {
                action: "reject",
                id: "good@example.com",
                ip: "192.0.2.1",
                scan_time: 0.25,
                score: 16.5,
                size: 6100,
                symbols: {A_SYMBOL: {score: 0}, B_SYMBOL: {score: 0}},
                unix_time: 1700000009
            },
            {
                action: [payload("action")],
                id: "bad@example.com",
                ip: [payload("ip")],
                scan_time: [payload("scan_time")],
                score: [payload("score")],
                size: 1,
                symbols: {[payload("symbol")]: {score: 0}},
                unix_time: 1700000000
            },
        ]);
        await loginAndWait(page, testInfo);
        await page.locator("#history_nav").click();
        const table = "#historyTable_history";
        await expect(page.locator(`${table} .tabulator-row`)).toHaveCount(2);

        const bad = rowById(page, table, "bad@example.com");
        await shrinkPage(page, cell(bad, "ip"));
        const details = await expandRow(bad);
        await expectNoScript(page);
        await expect(details).toContainText(`["${payload("ip")}"]`);
        await expect(details).toContainText(payload("symbol"));
        await expect(cell(bad, "action")).toHaveText(`["${payload("action")}"]`);
        await expect(cell(bad, "score")).toHaveText("NaN");

        const good = rowById(page, table, "good@example.com");
        await expect(cell(good, "action")).toHaveText("reject");
        await expect(cell(good, "score")).toHaveText("16.5");
        await expect(cell(good, "size")).toHaveText("5.96 KiB");
        await expect(await expandRow(good)).toContainText("A_SYMBOL, B_SYMBOL");
    });

    test("rows of the errors table", async ({page}, testInfo) => {
        // A long history above keeps the wide layout of the table after the resize
        await fulfillJSON(page, /\/history\?/, {rows: [], version: 2});
        await fulfillJSON(page, "**/errors", [
            {id: "good", message: "a <b> message", module: "map", pid: 42, ts: 1700000009.5, type: "main"},
            {
                id: "bad",
                message: [payload("message")],
                module: [payload("module")],
                pid: [payload("pid")],
                ts: payload("ts"),
                type: {type: payload("type")}
            },
            null,
        ]);
        await loginAndWait(page, testInfo);
        await page.locator("#history_nav").click();
        await expect(page.locator("#errorsLog .tabulator-row")).toHaveCount(2);

        const bad = rowById(page, "#errorsLog", "bad");
        await shrinkPage(page, cell(bad, "module"));
        const details = await expandRow(bad);
        await expectNoScript(page);
        await expect(details).toContainText(`["${payload("module")}"]`);
        await expect(cell(bad, "message")).toHaveText(`["${payload("message")}"]`);
        await expect(cell(bad, "type")).toContainText(payload("type"));
        await expect(cell(bad, "pid")).toHaveText("NaN");

        const good = rowById(page, "#errorsLog", "good");
        await expect(cell(good, "message")).toHaveText("a <b> message");
        await expect(cell(good, "pid")).toHaveText("42");
    });

    test("name of a symbol, which is saved unchanged", async ({page}, testInfo) => {
        const symbol = `X">${payload("symbol")}`;
        await fulfillJSON(page, "**/symbols", [{
            group: "test",
            rules: [{description: "A symbol", frequency: 0, frequency_stddev: 0, symbol: symbol, time: 0, weight: 1.5}],
        }]);
        let saved = null;
        await page.route("**/savesymbols", (route) => {
            saved = JSON.parse(route.request().postData());
            return route.fulfill({status: 200, contentType: "application/json", body: '{"success":true}'});
        });
        await loginAndWait(page, testInfo);
        await page.locator("#symbols_nav").click();

        await expect(page.locator('#symbolsTable .tabulator-cell[tabulator-field="symbol"]')).toHaveText(symbol);
        const score = page.locator("#symbolsTable .scorebar");
        await expect(score).toHaveValue("1.50");
        await expect(score).toHaveAttribute("id", `_sym_${symbol}`);
        await expectNoScript(page);

        await score.fill("2.25");
        await score.blur();
        await page.locator("#save-alert").getByRole("button", {exact: true, name: "Save"}).click();
        await expect.poll(() => saved).toEqual([{name: symbol, value: 2.25}]);
    });

    test("version and fuzzy hash count of a neighbour", async ({page, baseURL, request}, testInfo) => {
        const {readOnlyPassword} = testInfo.project.use.rspamdPasswords;
        const baseStat = await (await request.get("/stat", {headers: {Password: readOnlyPassword}})).json();

        await fulfillJSON(page, "**/neighbours", {srv1: {host: "127.0.0.1", url: `${baseURL}/n1/`}});
        await fulfillJSON(page, "**/n1/**", {});
        await fulfillJSON(page, "**/n1/auth", {auth: "ok"});
        await fulfillJSON(page, "**/n1/stat", {
            ...baseStat,
            fuzzy_hashes: {[payload("storage")]: payload("count"), good: 1234567},
            version: payload("version"),
        });
        await loginAndWait(page, testInfo);

        await expect(page.locator('#statWidgets [title="Most common version across servers"] strong'))
            .toHaveText(payload("version"));
        const storages = page.locator("#fuzzyTable tbody tr");
        await expect(storages.filter({hasText: "good"}).locator("td.text-end")).toHaveText("1234567");
        await expect(storages.filter({hasText: payload("storage")}).locator("td.text-end")).toHaveText(payload("count"));
        await expectNoScript(page);
    });
});

test("Delist button and external links do not expose the WebUI", async ({page}, testInfo) => {
    const hash = "abcdef0123456789";
    await fulfillJSON(page, /\/history\?/, {
        rows: [historyRow({
            fuzzy_hashes: [hash],
            symbols: {FUZZY_DENIED: {name: "FUZZY_DENIED", options: [`1:${hash.substring(0, 10)}:1.00:txt`], score: 6.5}},
        })],
        version: 2,
    });
    await loginAndWait(page, testInfo);
    // Record the call: the test must not contact the external host
    await page.evaluate(() => {
        window.open = (...args) => {
            window.openArgs = args;
            return null;
        };
    });

    await page.locator("#history_nav").click();
    const details = await expandRow(rowById(page, "#historyTable_history", "row@example.com"));
    await details.locator("button.fuzzy-delist").click();
    expect(await page.evaluate(() => window.openArgs)).toEqual([
        `https://bl.rspamd.com/removal?type=fuzzy&hash=${hash}`, "_blank", "noopener,noreferrer"
    ]);

    await expect(page.locator('a[target="_blank"]')).not.toHaveCount(0);
    await expect(page.locator('a[target="_blank"]:not([rel="noopener noreferrer"])')).toHaveCount(0);
});

test("No Password header is sent without a password", async ({page}) => {
    // /stat answers without a password, as it does for an address in secure_ip.
    // It has no version, so /auth is asked for it as well. All replies are mocked:
    // a request without a password would count as a failed login.
    const replies = {
        auth: {auth: "ok", version: "1.0"},
        stat: {config_id: "test", read_only: false, scan_times: [], scanned: 0, uptime: 60},
    };
    const requests = [];
    await page.route(isAPI, (route) => {
        const name = new URL(route.request().url()).pathname.substring(1);
        requests.push({name: name, password: route.request().headers().password});
        return route.fulfill({
            status: 200,
            contentType: "application/json",
            body: JSON.stringify(replies[name] ?? {}),
        });
    });

    await page.goto("/");
    await expect(page.locator("#navBar")).not.toHaveClass(/d-none/, {timeout: 30000});
    await expect(page.locator("#clusterTable tbody tr[data-server]").first()).toBeVisible();

    const names = ["neighbours", "stat", "auth", "healthy", "ready", "plugins/fuzzy/storages", "plugins/fuzzy/status"];
    await expect.poll(() => names.filter((name) => !requests.some((r) => r.name === name))).toEqual([]);
    expect(requests.filter((r) => typeof r.password !== "undefined")).toEqual([]);
});
