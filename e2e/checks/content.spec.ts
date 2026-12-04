// Checks on the text of every page and every rendered report.

import type { Page } from "@playwright/test";
import { mockAll, PAGES, REPORTS } from "../scenarios";
import { expect, overall, test } from "../test";

// The site never calls anything quantum-safe. These exact sentences use the
// word on purpose, to say so. They are removed from the text first, and any
// other use of the words in BANNED fails the test. A new disclaimer must be
// added here on purpose, as an exact sentence; do not loosen the check.
const DISCLAIMERS = [
  "We never call an account quantum-safe.", // src/pages/index.astro:123
  "A scan only sees public keys, so we never call an account quantum-safe.", // src/pages/index.astro:184
  "A clean result does not make an account quantum-safe.", // src/scripts/account-report.ts:189
  "This does not make the account quantum-safe.", // src/lib/assess.ts:152
  "Ed25519 is a good choice: it is short, fast and strong against classical attacks (it is not quantum-safe).", // src/lib/assess.ts:200
];
const BANNED = /quantum[\s-]?(safe|proof|resistant|secure)/gi;

/** All text a visitor can read, with every FAQ answer opened. */
async function visibleText(page: Page) {
  await page.locator("details:not([open]) > summary").evaluateAll((all) => all.forEach((s) => (s.parentElement as HTMLDetailsElement).open = true));
  const meta = await page.locator('meta[name="description"]').getAttribute("content");
  return [await page.title(), meta ?? "", await page.locator("body").innerText()].join("\n");
}

/** Each banned word left after removing the disclaimers, with some text around it. */
function claims(text: string) {
  const rest = DISCLAIMERS.reduce((t, d) => t.split(d).join(" "), text.replace(/\s+/g, " "));
  return [...rest.matchAll(BANNED)].map((m) => rest.slice(Math.max(0, m.index - 60), m.index + m[0].length + 20));
}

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
