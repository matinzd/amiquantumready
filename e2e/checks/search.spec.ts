import type { Page, Route } from "@playwright/test";
import { SSH_GITHUB, SSH_OPENSSH_74, TLS_AMAZON, TLS_CLOUDFLARE } from "../fixtures";
import { expect, mockEndpoint, overall, test } from "../test";

test("#q= fills the search box and runs the check", async ({ page }) => {
  const requests = await mockEndpoint(page, "/api/tls/", { body: { result: TLS_CLOUDFLARE } });
  await page.goto("/check/websites/#q=%20Cloudflare.com%20");
  await expect(page.locator("#search-input")).toHaveValue("Cloudflare.com");
  await expect(overall(page)).toBeVisible();
  expect(requests.map((r) => r.body)).toEqual([{ host: "cloudflare.com" }]);
  await expect(page).toHaveTitle(/^cloudflare\.com · Website check · /);
});

test("the homepage form opens the chosen check", async ({ page }) => {
  const requests = await mockEndpoint(page, "/api/ssh/", { body: { result: SSH_GITHUB } });
  await page.goto("/");
  const form = page.locator("form[data-search]").first();
  await form.getByLabel("Service").selectOption("ssh-servers");
  await form.locator("#search-input").fill("github.com");
  await form.getByRole("button", { name: "Check" }).click();
  await expect(page).toHaveURL("/check/ssh-servers/#q=github.com");
  await expect(overall(page)).toHaveText("Overall: Moderate");
  expect(requests).toHaveLength(1);
});

test("a legacy ?q= link moves the value to #q= and runs the check", async ({ page }) => {
  const requests = await mockEndpoint(page, "/api/tls/", { body: { result: TLS_CLOUDFLARE } });
  await page.goto("/check/websites/?q=cloudflare.com");
  await expect(overall(page)).toHaveText("Overall: Moderate");
  await expect(page).toHaveURL("/check/websites/#q=cloudflare.com");
  expect(new URL(page.url()).search).toBe("");
  await expect(page.locator("#search-input")).toHaveValue("cloudflare.com");
  expect(requests.map((r) => r.body)).toEqual([{ host: "cloudflare.com" }]);
});

const TLS: Record<string, unknown> = { "cloudflare.com": TLS_CLOUDFLARE, "amazon.com": TLS_AMAZON };
const SSH: Record<string, unknown> = { "github.com": SSH_GITHUB, "old.example.com": SSH_OPENSSH_74 };
const replyByHost = (results: Record<string, unknown>) => (route: Route) =>
  route.fulfill({ contentType: "application/json", body: JSON.stringify({ result: results[route.request().postDataJSON().host] }) });
const headline = (page: Page) => page.locator("#state-report h2").first();

test("a new #q= runs a new check", async ({ page }) => {
  const requests = await mockEndpoint(page, "/api/tls/", replyByHost(TLS));
  await page.goto("/check/websites/#q=cloudflare.com");
  await expect(headline(page)).toHaveText("Uses post-quantum key exchange");

  await page.evaluate(() => (location.hash = "#q=amazon.com"));
  await expect(headline(page)).toHaveText("No post-quantum key exchange");
  await expect(page.locator("#search-input")).toHaveValue("amazon.com");

  // The search form on the check page changes only the fragment, and the same value checks again.
  await page.locator("#search-input").fill("cloudflare.com");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(headline(page)).toHaveText("Uses post-quantum key exchange");
  await page.getByRole("button", { name: "Check" }).click();
  await expect.poll(() => requests.length).toBe(4);
  await expect(headline(page)).toHaveText("Uses post-quantum key exchange");
  expect(requests.map((r) => (r.body as { host: string }).host)).toEqual(["cloudflare.com", "amazon.com", "cloudflare.com", "cloudflare.com"]);

  // A link to a section is not a new check.
  await page.evaluate(() => (location.hash = "#faq"));
  await expect(headline(page)).toHaveText("Uses post-quantum key exchange");
  expect(requests).toHaveLength(4);
});

const stale = [
  ["websites", "/api/tls/", TLS, "cloudflare.com", "amazon.com", "No post-quantum key exchange"],
  ["ssh-servers", "/api/ssh/", SSH, "github.com", "old.example.com", "No post-quantum key exchange"],
] as const;

for (const [check, api, results, first, second, expected] of stale) {
  test(`${check}: a slow older response never replaces a newer one`, async ({ page }) => {
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    const reply = replyByHost(results);
    await mockEndpoint(page, api, async (route) => {
      if (route.request().postDataJSON().host === first) await held;
      await reply(route);
    });
    await page.goto(`/check/${check}/#q=${first}`);
    await expect(page.locator("#state-loading")).toBeVisible();
    await page.evaluate((h) => (location.hash = `#q=${h}`), second);
    await expect(headline(page)).toHaveText(expected);

    // Now let the first response arrive, and give the page time to handle it.
    const finished = page.waitForEvent("requestfinished", (r) => r.url().endsWith(api) && r.postDataJSON().host === first);
    release();
    await finished;
    await page.evaluate(() => new Promise((r) => setTimeout(r, 300)));
    await expect(headline(page)).toHaveText(expected);
    await expect(page.locator("#search-input")).toHaveValue(second);
  });
}

test("an empty search does not navigate", async ({ page }) => {
  await page.goto("/check/websites/");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page).toHaveURL("/check/websites/");
  await expect(page.locator("#search-input")).toBeFocused();
  await expect(page.locator("#state-idle")).toBeVisible();
});

const invalid = [
  ["websites", "https://example.com:8443/", "Enter a hostname such as example.com, without https:// or a port."],
  ["websites", "intranet", "Enter a hostname such as example.com, without https:// or a port."],
  ["ssh-servers", "ssh://example.com:2222", "Enter a hostname or public IP address such as ssh.example.com, without ssh:// or a port."],
  ["github", "not a user", "That is not a valid GitHub username."],
  ["gitlab", "bad.git", "That is not a valid GitLab username."],
  ["email", "not-an-email", "That is not a valid email address."],
  ["domain", "exa mple.com", "That is not a valid domain name."],
] as const;

for (const [service, q, message] of invalid) {
  test(`${service}: invalid input "${q}" shows a message and sends nothing`, async ({ page, external }) => {
    const sent: string[] = [];
    page.on("request", (r) => {
      if (r.resourceType() === "fetch" || r.resourceType() === "xhr") sent.push(r.url());
    });
    await page.goto(`/check/${service}/#q=${encodeURIComponent(q)}`);
    await expect(page.locator("#state-error [data-error-message]")).toHaveText(message);
    await expect(page.locator("#state-report")).toBeEmpty();
    expect(sent).toEqual([]);
    expect(external).toEqual([]);
  });
}
