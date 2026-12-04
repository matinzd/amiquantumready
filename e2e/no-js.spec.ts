// JavaScript off, at phone width (the menu button and the no-JS links exist only below md).

import { PAGES, REPORTS } from "./scenarios";
import { expect, test } from "./test";

const urls = [...PAGES, ...REPORTS.map((u) => u.split("?")[0])];

for (const url of urls) {
  test(`${url} renders without JavaScript`, async ({ page }) => {
    const res = await page.goto(url);
    expect(res!.status()).toBe(url === "/no-such-page/" ? 404 : 200);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(page.locator("footer")).toBeVisible();

    // The menu button cannot work, so it is hidden and the <noscript> links show instead.
    await expect(page.locator("#menu-button")).toBeHidden();
    await expect(page.locator("#mobile-menu")).toBeHidden();
    await expect(page.locator("header a:visible")).toHaveText([/Am I Quantum Ready/, "Services", "Why it matters", "Stay informed", "GitHub"]);

    const { width, viewport } = await page.evaluate(() => ({ width: document.documentElement.scrollWidth, viewport: document.documentElement.clientWidth }));
    expect(width).toBeLessThanOrEqual(viewport);
  });
}

test("the check pages without JavaScript show what each check reads", async ({ page }) => {
  await page.goto("/check/ssh-servers/");
  await expect(page.locator("#state-idle")).toBeVisible();
  // getByText skips <noscript> content, so use CSS.
  const note = page.locator("#state-idle noscript p");
  await expect(note).toBeVisible();
  await expect(note).toHaveText("This check needs JavaScript to show the report.");
  await expect(page.locator("#state-report")).toBeHidden();
});

test("the browser check without JavaScript does not show a check that never ends", async ({ page }) => {
  // Site bug: src/pages/check/browser.astro:23 shows #state-loading ("Checking
  // your connection…" with a spinner) by default and has no <noscript> note,
  // so without JavaScript the spinner runs forever. Remove test.fail() once fixed.
  test.fail();
  await page.goto("/check/browser/");
  await expect(page.locator("#state-loading")).toBeHidden({ timeout: 1000 });
});
