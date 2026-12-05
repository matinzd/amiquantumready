// iPhone 13 screen size, against the production CSS.

import type { Page } from "@playwright/test";
import { mockAll, PAGES, REPORTS } from "./scenarios";
import { expect, overall, pageEdges, test } from "./test";

const overflow = (page: Page) =>
  page.evaluate(() => ({ page: document.documentElement.scrollWidth, viewport: document.documentElement.clientWidth }));

for (const url of [...PAGES, ...REPORTS]) {
  test(`${url} has no horizontal scroll`, async ({ page }) => {
    await mockAll(page);
    await page.goto(url);
    if (REPORTS.includes(url)) await expect(overall(page)).toBeVisible();
    const { page: width, viewport } = await overflow(page);
    expect(width, `page is ${width}px wide in a ${viewport}px viewport`).toBeLessThanOrEqual(viewport);
  });
}

test("every page uses the same content edges", async ({ page }) => {
  await mockAll(page);
  const edges = new Set<string>();
  for (const url of [...PAGES, ...REPORTS]) {
    await page.goto(url);
    if (REPORTS.includes(url)) await expect(overall(page)).toBeVisible();
    for (const e of await pageEdges(page)) edges.add(`${e} on ${url}`);
  }
  expect([...new Set([...edges].map((e) => e.split(" ")[0]))], [...edges].join("\n")).toHaveLength(1);
});

test.describe("menu", () => {
  const button = (page: Page) => page.getByRole("button", { name: "Menu" });
  const menu = (page: Page) => page.locator("#mobile-menu");

  test.beforeEach(async ({ page }) => {
    await page.goto("/check/websites/");
    await expect(button(page)).toBeVisible();
    await expect(button(page)).toHaveAttribute("aria-expanded", "false");
    await expect(menu(page)).toBeHidden();
  });

  test("the button opens and closes it", async ({ page }) => {
    await button(page).tap();
    await expect(menu(page)).toBeVisible();
    await expect(button(page)).toHaveAttribute("aria-expanded", "true");
    await expect(menu(page).locator("a:visible")).toHaveText(["Services", "Learn", "News", "Stay informed", "Source code on GitHub"]);
    await button(page).tap();
    await expect(menu(page)).toBeHidden();
    await expect(button(page)).toHaveAttribute("aria-expanded", "false");
  });

  test("Escape closes it", async ({ page }) => {
    await button(page).tap();
    await expect(menu(page)).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(menu(page)).toBeHidden();
    await expect(button(page)).toHaveAttribute("aria-expanded", "false");
  });

  test("a tap outside closes it", async ({ page }) => {
    await button(page).tap();
    await expect(menu(page)).toBeVisible();
    const viewport = page.viewportSize()!;
    await page.touchscreen.tap(viewport.width / 2, viewport.height - 40); // below the menu
    await expect(menu(page)).toBeHidden();
    await button(page).tap();
    await expect(menu(page)).toBeVisible();
    await page.locator("#state-idle").tap();
    await expect(menu(page)).toBeHidden();
  });

  test("a link closes it and navigates", async ({ page }) => {
    await button(page).tap();
    await menu(page).getByRole("link", { name: "Learn" }).tap();
    await expect(page).toHaveURL("/learn/");
    await expect(menu(page)).toBeHidden();
  });

  test("only the menu links are shown, not the no-JS list", async ({ page }) => {
    await expect(page.locator("header a:visible")).toHaveCount(1); // the logo
  });
});
