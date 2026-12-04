import { SSH_GITHUB, TLS_CLOUDFLARE } from "../fixtures";
import { expect, mockEndpoint, overall, test } from "../test";

test("?q= fills the search box and runs the check", async ({ page }) => {
  const requests = await mockEndpoint(page, "/api/tls/", { body: { result: TLS_CLOUDFLARE } });
  await page.goto("/check/websites/?q=%20Cloudflare.com%20");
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
  await expect(page).toHaveURL("/check/ssh-servers/?q=github.com");
  await expect(overall(page)).toHaveText("Overall: Moderate");
  expect(requests).toHaveLength(1);
});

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
    await page.goto(`/check/${service}/?q=${encodeURIComponent(q)}`);
    await expect(page.locator("#state-error [data-error-message]")).toHaveText(message);
    await expect(page.locator("#state-report")).toBeEmpty();
    expect(sent).toEqual([]);
    expect(external).toEqual([]);
  });
}
