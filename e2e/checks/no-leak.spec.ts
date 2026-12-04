// The checked value stays in the URL fragment, so no request to our own site
// carries it: not in a URL, not in a Referer header. The API calls send no
// Referer at all.

import type { Page, Request } from "@playwright/test";
import { mockAll } from "../scenarios";
import { expect, overall, test } from "../test";

const CASES = [
  ["github", "octo"],
  ["gitlab", "fox"],
  ["email", "alice@example.org"],
  ["domain", "cloudflare.com"],
  ["websites", "cloudflare.com"],
  ["ssh-servers", "github.com"],
] as const;

/** Every request to our own site (the preview server on localhost), with its headers. */
function ownRequests(page: Page) {
  const seen: Promise<{ url: string; method: string; headers: Record<string, string> }>[] = [];
  page.on("request", (r: Request) => {
    if (new URL(r.url()).hostname === "localhost") seen.push(r.allHeaders().then((headers) => ({ url: r.url(), method: r.method(), headers })));
  });
  const all = () => Promise.all(seen);
  return { all, count: async (method: string) => (await all()).filter((r) => r.method === method).length };
}

for (const [check, value] of CASES) {
  test(`${check}: requests to our site do not carry the checked value`, async ({ page }) => {
    await mockAll(page);
    const requests = ownRequests(page);
    await page.goto(`/check/${check}/#q=${encodeURIComponent(value)}`);
    await expect(overall(page)).toBeVisible();
    // A second check through the search form on the page.
    await page.locator("#search-input").fill(value);
    await page.getByRole("button", { name: "Check" }).click();
    await expect(overall(page)).toBeVisible();

    if (check === "websites" || check === "ssh-servers") await expect.poll(() => requests.count("POST")).toBe(2);
    const all = await requests.all();
    expect(all.length).toBeGreaterThan(0);
    const needle = new RegExp(value.replace(/[.@]/g, (c) => `(\\${c}|${encodeURIComponent(c)})`), "i");
    for (const r of all) {
      expect(r.url, `URL of ${r.method} ${r.url}`).not.toMatch(needle);
      expect(r.headers.referer ?? "", `Referer of ${r.method} ${r.url}`).not.toMatch(needle);
      if (new URL(r.url).pathname.startsWith("/api/")) expect(r.headers.referer, `Referer of ${r.url}`).toBeUndefined();
    }
  });
}
