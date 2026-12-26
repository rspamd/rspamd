import {expect} from "@playwright/test";

export async function login(page, password) {
    await page.goto("/");
    const input = page.locator("#connectPassword");
    await input.fill(password);
    await page.locator("#connectButton").click();
}

export async function loginAndWait(page, testInfo) {
    const {enablePassword} = testInfo.project.use.rspamdPasswords;
    await login(page, enablePassword);
    await expect(page.locator("#navBar")).not.toHaveClass(/d-none/, {timeout: 30000});
    await expect(page.locator("#connectDialog")).toBeHidden({timeout: 10000});
}

export async function openScanTab(page, testInfo) {
    await loginAndWait(page, testInfo);
    await page.locator("#scan_nav").click();
    // The module of the tab disables the button when its handlers are in place
    await expect(page.locator('#scan button[data-upload="checkv2"]')).toBeDisabled();
}
