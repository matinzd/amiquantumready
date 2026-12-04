// JavaScript off, at phone width (the menu button and the no-JS links exist only below md).

import { PAGES, REPORTS } from "./scenarios";
import { expect, test } from "./test";

const urls = [...PAGES, ...REPORTS.map((u) => u.split("#")[0])];

for (const url of urls) {
  test(`${url} renders without JavaScript`, async ({ page }) => {
    const res = await page.goto(url);
    expect(res!.status()).toBe(url === "/no-such-page/" ? 404 : 200);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.locator("footer")).toBeVisible();

    // The menu button cannot work, so it is hidden and the <noscript> links show instead.
    await expect(page.locator("#menu-button")).toBeHidden();
    await expect(page.locator("#mobile-menu")).toBeHidden();
    await expect(page.locator("header a:visible")).toHaveText([/Am I Quantum Ready/, "Services", "Why it matters", "News", "Stay informed", "GitHub"]);

    const { width, viewport } = await page.evaluate(() => ({ width: document.documentElement.scrollWidth, viewport: document.documentElement.clientWidth }));
    expect(width).toBeLessThanOrEqual(viewport);
  });
}

const CHECK_PAGES = REPORTS.map((u) => u.split("#")[0]);

for (const url of CHECK_PAGES) {
  test(`${url} says the check needs JavaScript`, async ({ page }) => {
    await page.goto(url);
    // getByText skips <noscript> content, so use CSS.
    const note = page.locator("main noscript p");
    await expect(note).toHaveCount(1);
    await expect(note).toBeVisible();
    await expect(note).toHaveText("This check needs JavaScript to show the report.");
    await expect(page.locator("#state-loading")).toBeHidden();
    await expect(page.locator("#state-report")).toBeHidden();
  });
}

test("the browser check does not show a check that never ends", async ({ page }) => {
  await page.goto("/check/browser/");
  await expect(page.getByText("Checking your connection")).toBeHidden();
  await expect(page.locator("#state-loading")).toBeHidden();
});
