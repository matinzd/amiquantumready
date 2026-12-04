// Checks on the text of every page and every rendered report.

import type { Page } from "@playwright/test";
import { mockAll, PAGES, REPORTS } from "../scenarios";
import { expect, overall, test } from "../test";

// The site never calls anything quantum-safe. These disclaimers use the word
// on purpose, to say so. Any other sentence with it fails the test.
const DISCLAIMERS = new Set([
  "We never call an account quantum-safe.",
  "A scan only sees public keys, so we never call an account quantum-safe.",
  "A clean result does not make an account quantum-safe.",
  "This does not make the account quantum-safe.",
  "Ed25519 is a good choice: it is short, fast and strong against classical attacks (it is not quantum-safe).",
]);

/** All text a visitor can read, with every FAQ answer opened. */
async function visibleText(page: Page) {
  await page.locator("details:not([open]) > summary").evaluateAll((all) => all.forEach((s) => (s.parentElement as HTMLDetailsElement).open = true));
  const meta = await page.locator('meta[name="description"]').getAttribute("content");
  return [await page.title(), meta ?? "", await page.locator("body").innerText()].join("\n");
}

const claims = (text: string) =>
  text
    .split(/\n+|(?<=[.!?])\s+/)
    .map((s) => s.trim())
    .filter((s) => /quantum[\s-]?(safe|proof)/i.test(s) && !DISCLAIMERS.has(s));

async function open(page: Page, url: string) {
  await mockAll(page);
  await page.goto(url);
  if (url.startsWith("/check/") && url !== "/check/other/") await expect(overall(page)).toBeVisible();
}

for (const url of [...PAGES, ...REPORTS]) {
  test(`${url} never calls anything quantum-safe`, async ({ page }) => {
    await open(page, url);
    expect(claims(await visibleText(page))).toEqual([]);
  });

  // Inter's "calt" turns the x in mlkem768x25519 into ×. The site turns it off
  // in the report and FAQ areas; every digit-x-digit text must be covered.
  test(`${url} draws algorithm names with a plain x`, async ({ page }) => {
    await open(page, url);
    for (const id of ["#faq", "#algorithms", "#state-idle", "#state-report"]) {
      const node = page.locator(id);
      if ((await node.count()) === 0) continue;
      await expect(node, id).toHaveCSS("font-feature-settings", '"calt" 0');
    }
    const exposed = await page.evaluate(() => {
      const out: string[] = [];
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        const el = n.parentElement!;
        if (!/\dx\d/.test(n.textContent ?? "") || !el.checkVisibility() || el.closest("script, style")) continue;
        const style = getComputedStyle(el);
        if (!/"calt" 0/.test(style.fontFeatureSettings) && !/mono/i.test(style.fontFamily)) out.push(n.textContent!.trim());
      }
      return out;
    });
    expect(exposed).toEqual([]);
  });
}

test("the homepage algorithm table shows mlkem768x25519-sha256 with calt off", async ({ page }) => {
  await page.goto("/");
  const cell = page.locator("#algorithms").getByText("mlkem768x25519-sha256").first();
  await expect(cell).toBeVisible();
  await expect(cell).toHaveCSS("font-feature-settings", '"calt" 0');
});
