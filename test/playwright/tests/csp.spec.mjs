import {expect, test} from "@playwright/test";
import {fulfillJSON, historyRow} from "../helpers/mock.mjs";
import {login, loginAndWait} from "../helpers/auth.mjs";
import {clickWhileScrolling} from "../helpers/click.mjs";

// The WebUI must work with the Content-Security-Policy of the controller, which
// permits no inline script, no inline event handler and no style attribute.
const POLICY = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; object-src 'none'; " +
    "child-src 'none'";

test.beforeEach(async ({page, request}) => {
    // Apply the policy here if the server under test does not send one
    const {"content-security-policy": policy} = (await request.get("/")).headers();
    if (!policy) {
        await page.route((url) => url.pathname === "/", async (route) => {
            const response = await route.fetch();
            await route.fulfill({
                headers: {...response.headers(), "content-security-policy": POLICY},
                response: response,
            });
        });
    }
    await page.addInitScript(() => {
        window.violations = [];
        document.addEventListener("securitypolicyviolation", (e) => {
            window.violations.push(`${e.effectiveDirective} ${e.blockedURI} ${e.sourceFile}:${e.lineNumber}`);
        });
    });
});

test("The WebUI does not violate the policy", async ({page}, testInfo) => {
    const pageErrors = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    // Replies that fill every table. Nothing is scanned or saved: other specs
    // count the messages of the server.
    const {readOnlyPassword} = testInfo.project.use.rspamdPasswords;
    const stat = await (await page.request.get("/stat", {headers: {Password: readOnlyPassword}})).json();
    Object.assign(stat, {
        actions: {"add header": 1, "greylist": 1, "no action": 5, "reject": 2, "rewrite subject": 1, "soft reject": 1},
        fuzzy_hashes: {"rspamd.com": 1234567},
        scanned: 11,
        statfiles: [["ham", 100], ["spam", 300]].map(([name, revision]) => ({
            class: name,
            classifier: {min_learns: 200, name: "bayes", type: "binary"},
            revision: revision,
            symbol: `BAYES_${name.toUpperCase()}`,
        })),
    });
    // Without a password the server has to answer, which opens the login dialog
    await page.route("**/stat", (route) => (route.request().headers().password
        ? route.fulfill({body: JSON.stringify(stat), contentType: "application/json", status: 200})
        : route.continue()));
    await fulfillJSON(page, /\/history\?/, {rows: [historyRow({}), historyRow({action: "reject"})], version: 2});
    await fulfillJSON(page, "**/checkv2", {
        "action": "reject",
        "message-id": "scan@example.com",
        "required_score": 15,
        "score": 20,
        "symbols": {TEST_SYMBOL: {description: "A symbol", name: "TEST_SYMBOL", options: ["an option"], score: 20}},
        "time_real": 0.1,
    });
    await fulfillJSON(page, "**/maps", [
        {description: "A map", editable: true, loaded: true, map: 1, type: "file", uri: "/small.map"},
        {description: "A map", editable: true, loaded: true, map: 2, type: "file", uri: "/large.map"},
    ]);
    await page.route("**/getmap", (route) => route.fulfill({
        body: "# comment\nexample.com\n".repeat(route.request().headers().map === "1" ? 1 : 500),
        contentType: "text/plain",
        status: 200,
    }));
    await fulfillJSON(page, "**/savemap", {success: true});

    await login(page, "wrong password");
    await expect(page.locator("#authUnauthorizedFeedback")).toBeVisible();
    await loginAndWait(page, testInfo);

    await test.step("status", async () => {
        // The bar of the learns balance keeps its proportions
        await expect.poll(async () => {
            const widths = await page.locator("#bayesTable .bayes-balance-segment")
                .evaluateAll((els) => els.map((el) => el.getBoundingClientRect().width));
            return widths.length === 2 ? widths[1] / widths[0] : null;
        }).toBeCloseTo(3, 0);
        await page.locator('#clusterTable tr[data-server="All SERVERS"] td').nth(2).click();
        await expect(page.locator("#clusterTable tr.cluster-details").first()).toBeVisible();
    });

    await test.step("throughput", async () => {
        await page.locator("#throughput_nav").click();
        await expect(page.locator("#graph svg").first()).toBeVisible();
        await page.locator("#selData").selectOption("week");
    });

    await test.step("configuration and map editor", async () => {
        await page.locator("#configuration_nav").click();
        for (const [name, editor] of [["/small.map", ".codejar-wrap #editor"], ["/large.map", "textarea#editor"]]) {
            // Bootstrap ignores hide() until the dialog is completely shown
            const shown = page.evaluate(() => new Promise((resolve) => {
                document.getElementById("modalDialog").addEventListener("shown.bs.modal", () => resolve(), {once: true});
            }));
            await page.locator("#listMaps .map-link", {hasText: name}).click();
            await shown;
            await page.locator(editor).click();
            await page.keyboard.type("example.org # typed\n");
            await page.locator("#modalSave").click();
            await expect(page.locator("#modalDialog")).toBeHidden();
        }
    });

    await test.step("symbols", async () => {
        await page.locator("#symbols_nav").click();
        await expect(page.locator("#symbolsTable .tabulator-row").first()).toBeVisible();
    });

    await test.step("scan", async () => {
        await page.locator("#scan_nav").click();
        await page.locator("#scanMsgSource").fill("Subject: test\n\ntext\n");
        await page.locator('#scan button[data-upload="checkv2"]').click();
        const row = page.locator("#historyTable_scan .tabulator-row");
        await expect(row.locator(".badge", {hasText: "reject"})).toHaveCSS("font-size", "11px");
        await expect(row.locator(".sym-order-toggle span").first()).toHaveCSS("font-weight", "400");
    });

    await test.step("selectors", async () => {
        await clickWhileScrolling(page.locator("#selectors_nav"));
        await expect(page.locator("#selectorsMsgArea")).toBeVisible();
    });

    await test.step("history", async () => {
        await page.locator("#history_nav").click();
        const row = page.locator("#historyTable_history .tabulator-row").first();
        await row.locator('.tabulator-cell[tabulator-field="id"]').click();
        await expect(row.locator(".tabulator-responsive-collapse")).toBeVisible();
        await page.locator("#filter_history").fill("reject");
        await expect(page.locator("#historyTable_history .tabulator-row")).toHaveCount(1);
    });

    await test.step("settings popover and theme", async () => {
        await page.locator("#settings").click();
        await expect(page.locator(".popover #settings-popover")).toBeVisible();
        await page.locator('.popover input[name="theme"][value="dark"]').check();
        await page.locator("#theme-toggle").click();
    });

    await test.step("error log", async () => {
        await page.route("**/actions", (route) => route.fulfill({status: 500, body: ""}));
        await page.locator("#configuration_nav").click();
        await page.locator("#error-log-badge button").click();
        await expect(page.locator("#errorLogTable tbody tr").first()).toBeVisible();
        await expect(page.locator("#noErrorsMessage")).toBeHidden();
        await page.locator("#clearErrorLog").click();
        await expect(page.locator("#noErrorsMessage")).toBeVisible();
        await expect(page.locator("#errorLogTable")).toBeHidden();
    });

    expect(await page.evaluate(() => window.violations)).toEqual([]);
    expect(pageErrors).toEqual([]);

    // The policy is in force, and a violation would have been seen
    await page.evaluate(() => {
        document.body.insertAdjacentHTML("beforeend", '<i style="color: red"></i><img src="data:," onerror="window.xss = 1">');
    });
    await expect.poll(() => page.evaluate(() => window.violations.join("\n"))).toMatch(/^script-src/m);
    await expect.poll(() => page.evaluate(() => window.violations.join("\n"))).toMatch(/^style-src/m);
    expect(await page.evaluate(() => window.xss ?? null)).toBeNull();
});

test("The loading indicator is displayed before the scripts are loaded", async ({page}) => {
    let release = null;
    const released = new Promise((resolve) => { release = resolve; });
    await page.route("**/*.js", async (route) => {
        await released;
        await route.continue();
    });

    await page.goto("/", {waitUntil: "commit"});
    await expect(page.locator("#loading")).toBeVisible();
    release();
    await expect(page.locator("#connectDialog")).toBeVisible();
    await expect(page.locator("#loading")).toBeHidden();
    expect(await page.evaluate(() => window.violations)).toEqual([]);
});

test("The page can be reloaded after a module has failed to load", async ({page}, testInfo) => {
    await loginAndWait(page, testInfo);
    await page.route("**/js/app/symbols.js", (route) => route.abort());
    await page.locator("#symbols_nav").click();

    const alert = page.locator(".notification-area .alert-danger");
    await expect(alert.locator("strong")).toHaveText("Module loading error: scripterror, module: app/symbols");
    await Promise.all([
        page.waitForEvent("load"),
        alert.getByRole("button", {name: "Reload"}).click(),
    ]);
    await expect(alert).toHaveCount(0);
    expect(await page.evaluate(() => window.violations)).toEqual([]);
});

test.describe("Without JavaScript", () => {
    test.use({javaScriptEnabled: false});

    test("a message is displayed and nothing seems to load", async ({page}) => {
        await page.goto("/");
        // Text locators ignore <noscript>
        await expect(page.locator(".notification-area .alert strong")).toBeVisible();
        await expect(page.locator("#loading")).toBeHidden();
    });
});
