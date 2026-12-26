import {expect, test} from "@playwright/test";
import {fulfillJSON, historyRow} from "../helpers/mock.mjs";
import {loginAndWait, openScanTab} from "../helpers/auth.mjs";

// A sender decides how long the fields of a message are: a row with such a
// message must not push the others out of sight.
const LONG = 100000;
const MAX_ROW_HEIGHT = 600;

function long(word) {
    return `${word} `.repeat(LONG / (word.length + 1)) + "last-word";
}

function cell(row, field) {
    return row.locator(`.tabulator-cell[tabulator-field="${field}"]`);
}

async function height(locator) {
    return (await locator.boundingBox()).height;
}

// The whole text can still be read
async function expectScrollable(locator) {
    await expect(locator).toContainText("last-word");
    await expect(locator).toHaveCSS("overflow-y", "auto");
    expect(await locator.evaluate((el) => {
        el.scrollTop = el.scrollHeight;
        return el.scrollTop > 0 && el.scrollTop + el.clientHeight >= el.scrollHeight - 1;
    })).toBe(true);
}

test("Recipients are counted when the server has cut their list", async ({page}, testInfo) => {
    const recipients = Array.from({length: 12}, (_, i) => `user${i}@example.com`);
    const first = recipients.slice(0, 3).join(",\u200B");
    const cut = [...recipients, "... (988 more)"];
    const rows = [
        [{rcpt_mime: cut, rcpt_smtp: cut}, `${first} … (1000)`],
        [{rcpt_mime: recipients, rcpt_smtp: cut}, `[${first} … (1000)] ${first} … (12)`],
        [{rcpt_mime: recipients, rcpt_smtp: recipients}, `${first} … (12)`],
        [{rcpt_mime: recipients.slice(0, 3), rcpt_smtp: recipients.slice(0, 3)}, first],
    ];
    await fulfillJSON(page, /\/history\?/, {
        rows: rows.map(([fields], i) => historyRow({...fields, unix_time: 1700000000 - i})),
        version: 2,
    });
    await loginAndWait(page, testInfo);
    await page.locator("#history_nav").click();
    const cells = cell(page.locator("#historyTable_history .tabulator-row"), "rcpt_mime_short");
    await expect(cells).toHaveCount(rows.length);
    expect(await cells.evaluateAll((els) => els.map((el) => el.textContent))).toEqual(rows.map(([, text]) => text));
});

test.describe("Rows of messages with long fields", () => {
    test("history", async ({page}, testInfo) => {
        const recipients = Array.from({length: 12}, (_, i) => `user${i}@example.com`);
        const ids = {long: "long@example.com", many: "many@example.com", plain: "plain@example.com"};
        const time = 1700000000;
        await fulfillJSON(page, /\/history\?/, {
            rows: [
                historyRow({
                    "message-id": `${ids.long} ${long("id")}`,
                    "rcpt_mime": [long("mime")],
                    "rcpt_smtp": [long("smtp")],
                    "sender_mime": long("from"),
                    "subject": long("subject"),
                    "unix_time": time + 2,
                    "user": long("user"),
                }),
                historyRow({
                    "message-id": ids.many,
                    "rcpt_mime": recipients,
                    "rcpt_smtp": recipients.slice(1),
                    "unix_time": time + 1,
                }),
                historyRow({"message-id": ids.plain, "unix_time": time}),
            ],
            version: 2,
        });
        await page.setViewportSize({width: 1400, height: 900});
        await loginAndWait(page, testInfo);
        await page.locator("#history_nav").click();

        const rows = page.locator("#historyTable_history .tabulator-row");
        await expect(rows).toHaveCount(3);
        const longRow = rows.filter({hasText: ids.long});
        expect(await height(longRow)).toBeLessThan(MAX_ROW_HEIGHT);
        for (const field of ["id", "rcpt_mime_short", "sender_mime", "subject", "user"]) {
            await expectScrollable(cell(longRow, field));
        }

        // Usual rows are displayed in full
        for (const id of [ids.many, ids.plain]) {
            const hidden = await rows.filter({hasText: id}).locator(".tabulator-cell")
                .evaluateAll((cells) => cells.filter((el) => el.scrollHeight > el.clientHeight).length);
            expect(hidden, id).toBe(0);
        }

        // The details are not a part of a cell, so the limit does not apply to them
        const closed = await height(longRow);
        await cell(longRow, "action").click();
        const details = longRow.locator(".tabulator-responsive-collapse");
        await expect(details).toContainText("TEST_SYMBOL");
        expect(await height(longRow)).toBeCloseTo(closed + await height(details), 0);
        await cell(longRow, "action").click();
        await expect(details).toBeHidden();
    });

    test("scan results", async ({page}, testInfo) => {
        await fulfillJSON(page, "**/checkv2", {
            "action": "no action",
            "message-id": long("id"),
            "required_score": 15,
            "score": 1.5,
            "symbols": {TEST_SYMBOL: {name: "TEST_SYMBOL", score: 1.5}},
            "time_real": 0.1,
        });
        await openScanTab(page, testInfo);
        await page.locator("#scanMsgSource").fill("Subject: test\n\ntext\n");
        await page.locator('#scan button[data-upload="checkv2"]').click();

        const row = page.locator("#historyTable_scan .tabulator-row");
        await expect(row.locator(".tabulator-responsive-collapse")).toContainText("TEST_SYMBOL");
        expect(await height(row)).toBeLessThan(MAX_ROW_HEIGHT);
        await expectScrollable(cell(row, "id"));
    });
});
