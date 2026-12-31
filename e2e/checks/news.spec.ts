// The news index and article pages: deadlines, key facts and the copy button.

import { expect, test } from "../test";

test.beforeEach(async ({ page }) => {
  await page.clock.setFixedTime(new Date(2026, 11, 5, 12));
});

test("the news index shows the latest item, what to do, and the key dates", async ({ page }) => {
  await page.goto("/news/");
  const latest = page.locator("article").first();
  await expect(latest.getByRole("heading", { level: 2 })).toHaveText("Cloudflare reissues its managed certificates on P-384 by January 15, 2027");
  await expect(latest.getByText("What to do")).toBeVisible();
  await expect(latest.getByText("· 80 days left")).toBeVisible();
  const keyDates = page.getByRole("region", { name: "Key dates" });
  const chrome = keyDates.getByRole("link", { name: /Chrome stops trusting/ });
  await expect(chrome).toBeVisible();
  await expect(chrome.getByText("· 100 days left")).toBeVisible();
  await expect(keyDates.getByRole("link", { name: /Microsoft will remove trust/ }).getByText("· 80 days left")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Earlier" })).toBeVisible();
  await expect(page.locator("#chrome-p256-ca-distrust")).toBeVisible();
  await expect(page.locator("#nsa-immediate-actions-pqc")).toBeVisible();
});

test("an article shows its key facts and copies the command", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/news/chrome-p256-ca-distrust/");
  const glance = page.getByRole("region", { name: "At a glance" });
  await expect(glance.getByText("· 100 days left")).toBeVisible();
  await expect(glance.getByText("Who is affected")).toBeVisible();
  await expect(page.getByRole("link", { name: /Check it here: Websites \(TLS\)/ })).toHaveAttribute("href", "/check/websites/");
  await expect(page.getByRole("region", { name: "Related checks" }).getByRole("link").first()).toHaveText(/Websites \(TLS\)/);

  await page.getByRole("button", { name: "Copy" }).click();
  await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(/^openssl s_client -connect example\.com:443/);
});

test("an article without a deadline shows its publish date", async ({ page }) => {
  await page.goto("/news/cirg-statement-1/");
  const glance = page.getByRole("region", { name: "At a glance" });
  await expect(glance.getByText("Published")).toBeVisible();
  await expect(page.locator("[data-until]")).toHaveCount(0);
});

test("the built RSS feed carries clean HTML with absolute links", async ({ request }) => {
  const res = await request.get("/rss.xml");
  expect(res.status()).toBe(200);
  const xml = await res.text();
  expect(xml).toContain("<rss version=\"2.0\"");
  expect(xml).toContain("https://amiquantumready.org/news/chrome-p256-ca-distrust/");
  expect(xml).toContain("https://amiquantumready.org/news/tailscale-pq-wireguard/");
  expect(xml).toContain("https://amiquantumready.org/check/websites/");
  expect(xml).not.toContain("data-astro-cid");
  expect(xml).not.toContain("&lt;script");
  expect(xml).not.toContain("&lt;button");
  expect(xml).not.toContain("href=&quot;/");
});
