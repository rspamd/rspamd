import {expect} from "@playwright/test";

// The page scrolls to the result after a scan. If it moves between pressing and
// releasing the mouse button, they hit different elements and there is no click.
// Takes a button or a tab, which is a link that is disabled after each switch.
export async function clickWhileScrolling(locator) {
    await expect(locator).not.toHaveAttribute("disabled");
    await locator.dispatchEvent("click");
}
