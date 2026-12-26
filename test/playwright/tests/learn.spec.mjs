import {fulfillJSON, mockTest as test} from "../helpers/mock.mjs";
import {loginAndWait, openScanTab} from "../helpers/auth.mjs";
import {expect} from "@playwright/test";

const REASON = "<id@example.com> contains less tokens than required for bayes classifier: 3 < 11";

// Texts of the alerts after a click on "Learn SPAM"
async function learn(page) {
    const alerts = page.locator(".notification-area .alert");
    await alerts.evaluateAll((els) => els.forEach((el) => el.remove()));
    await page.locator("#scanMsgSource").fill("Subject: test\n\ntext\n");
    await Promise.all([
        page.waitForResponse("**/learnspam"),
        page.locator('#scan button[data-upload="learnspam"]').click(),
    ]);
    await expect(alerts).not.toHaveCount(0);
    return await alerts.evaluateAll((els) => els.map((el) => [
        el.className.match(/alert-(danger|info|success)/)[1],
        el.textContent,
    ]));
}

test("Every reply to learning is told as it is", async ({page, mockReplies}, testInfo) => {
    let reply = null;
    mockReplies(/\/learnspam$/, () => reply);
    await openScanTab(page, testInfo);

    const cases = [
        [{json: {success: true}, status: 200}, ["success", "Data successfully uploaded"]],
        // Without a reason phrase, as in HTTP/2
        [{json: {error: REASON}, status: 422}, ["danger", expect.stringContaining(`HTTP 422: ${REASON}`)]],
        // The password is right: a fuzzy storage does not accept the hash
        [
            {json: {error: "fuzzy hash is skipped"}, status: 403},
            ["danger", expect.stringContaining("HTTP 403: fuzzy hash is skipped")],
            ["danger", "Request failed"],
        ],
        [{json: {error: REASON}, status: 208}, ["info", REASON]],
        [{json: {error: REASON}, reason: "Another reason", status: 208}, ["info", REASON]],
        // Older servers refuse with 204, whose body is not readable
        [{reason: REASON, status: 204}, ["info", REASON]],
        [{status: 204}, ["info", "HTTP 204"]],
        [{reason: "Why", status: 500}, ["danger", expect.stringContaining("HTTP 500: Why")], ["danger", "Request failed"]],
        [{status: 500}, ["danger", expect.stringMatching(/> HTTP 500$/)], ["danger", "Request failed"]],
    ];
    for (const [r, ...expected] of cases) {
        reply = r;
        expect(await learn(page), JSON.stringify(r)).toEqual(expected);
    }
});

test("Learning on several servers tells about each result", async ({page, baseURL, mockReplies}, testInfo) => {
    await fulfillJSON(page, "**/neighbours", Object.fromEntries(["n1", "n2", "n3", "n4"].map((name) => [name, {
        host: "127.0.0.1",
        url: `${baseURL}/${name}/`,
    }])));
    await fulfillJSON(page, /\/n\d\/(?!learnspam$)\w+$/, {auth: "ok"});
    const known = {json: {error: "already learned"}, status: 208};
    const replies = {n1: known, n2: {json: {success: true}, status: 200}, n3: {json: {error: REASON}, status: 422}, n4: known};
    mockReplies(/\/n\d\/learnspam$/, ({name}) => replies[name.substring(0, 2)]);
    await openScanTab(page, testInfo);
    await page.locator("#selLearnServers").selectOption("all");
    await page.locator("#scanMsgSource").fill("Subject: test\n\ntext\n");
    await page.locator('#scan button[data-upload="learnspam"]').click();

    const alerts = page.locator(".notification-area .alert");
    await expect(alerts).toHaveCount(3);
    await expect(alerts.and(page.locator(".alert-danger"))).toHaveText(`n3 > HTTP 422: ${REASON}`);
    await expect(alerts.and(page.locator(".alert-success"))).toHaveText("Data successfully uploaded");
    await expect(alerts.and(page.locator(".alert-info"))).toHaveText("already learned");
});

test("Requests that change something are sent with POST", async ({page, mockReplies}, testInfo) => {
    // The card is disabled without a writable storage
    await fulfillJSON(page, "**/plugins/fuzzy/storages", {storages: {local: {flags: {LOCAL: 1}, read_only: false}}});
    const requests = mockReplies(/\/(historyreset|fuzzydelhash)$/, () => ({json: {success: true}}));
    await openScanTab(page, testInfo);
    await page.locator("#fuzzyDelList").fill("abcdef 012345");
    await page.locator("#deleteHashesBtn").click();
    await expect.poll(() => requests.length).toBe(2);

    await page.locator("#history_nav").click();
    await expect(page.locator("#errorsLog .tabulator-row").first()).toBeVisible();
    page.once("dialog", (dialog) => dialog.accept());
    await page.locator("#resetHistory").click();
    await expect.poll(() => requests.map((r) => `${r.method} ${r.name}`))
        .toEqual(["POST fuzzydelhash", "POST fuzzydelhash", "POST historyreset"]);
});

test("The reason of an error is recognized without a reason phrase", async ({page, mockReplies}, testInfo) => {
    mockReplies(/\/plugins\/fuzzy\/storages$/, () => ({json: {error: "fuzzy_check is not enabled"}, status: 404}));
    await loginAndWait(page, testInfo);
    await page.locator("#scan_nav").click();
    await expect(page.locator("#fuzzyFlagText-picker option")).toHaveText("fuzzy_check disabled");
});
