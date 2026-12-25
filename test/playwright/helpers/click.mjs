import {expect} from "@playwright/test";

// The page scrolls to the result after a scan. If it moves between pressing and
// releasing the mouse button, they hit different elements and there is no click.
export async function clickWhileScrolling(locator) {
    await expect(locator).toBeEnabled();
    await locator.dispatchEvent("click");
}
