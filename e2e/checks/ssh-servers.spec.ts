import type { Page } from "@playwright/test";
import { SSH_GITHUB, SSH_OPENSSH_74, SSH_WEAK_HOST_KEYS } from "../fixtures";
import { expect, mockEndpoint, overall, test } from "../test";

const report = (page: Page) => page.locator("#state-report");
/** The list item of an algorithm in one of the "Offered algorithms" boxes. */
const algorithm = (page: Page, box: string, name: string) =>
  report(page).locator(`div:has(> h3:text-is("${box}"))`).locator("li", { has: page.getByText(name, { exact: true }) });

test("a github.com-like server", async ({ page }) => {
  const requests = await mockEndpoint(page, "/api/ssh/", { body: { result: SSH_GITHUB } });
  await page.goto("/check/ssh-servers/#q=git%40github.com");

  await expect(overall(page)).toHaveText("Overall: High");
  await expect(report(page).getByRole("heading", { level: 2, name: "Post-quantum key exchange, host keys to replace" })).toBeVisible();
  await expect(report(page).getByText("github.com (port 22)")).toBeVisible();
  await expect(report(page).getByText("Offered", { exact: true })).toBeVisible();
  await expect(algorithm(page, "Key exchange", "mlkem768x25519-sha256")).toContainText("Post-quantum hybrid");
  await expect(algorithm(page, "Host key algorithms", "ssh-rsa")).toContainText("Legacy");

  const legacy = report(page).locator("article").filter({ hasText: "Legacy host key algorithms offered for old clients" });
  await expect(legacy.locator("span").first()).toHaveText("Informational");
  await expect(legacy).toContainText("ssh-rsa");
  await expect(report(page).locator("article h3")).toHaveText([
    "Host key algorithms the U.S. government says to replace quickly",
    "Host key algorithms a future quantum computer could forge",
    "Legacy host key algorithms offered for old clients",
    "Post-quantum key exchange available",
  ]);

  // "git@" is stripped, and the host goes only in the POST body.
  expect(requests).toHaveLength(1);
  expect(requests[0].body).toEqual({ host: "github.com" });
  expect(requests[0].url).not.toContain("github");
});

test("an OpenSSH 7.4 server", async ({ page }) => {
  await mockEndpoint(page, "/api/ssh/", { body: { result: SSH_OPENSSH_74 } });
  await page.goto("/check/ssh-servers/#q=old.example.com");

  await expect(overall(page)).toHaveText("Overall: High");
  await expect(report(page).getByRole("heading", { level: 2, name: "No post-quantum key exchange" })).toBeVisible();
  await expect(report(page).getByText("Not offered", { exact: true })).toBeVisible();
  await expect(report(page).getByText("OpenSSH_7.4", { exact: true })).toBeVisible();
  await expect(report(page).getByText("Post-quantum hybrid")).toHaveCount(0);
  await expect(report(page).locator("article").filter({ hasText: "No post-quantum key exchange" })).toContainText("harvest now, decrypt later");
});

test("a server with only weak host keys", async ({ page }) => {
  await mockEndpoint(page, "/api/ssh/", { body: { result: SSH_WEAK_HOST_KEYS } });
  await page.goto("/check/ssh-servers/#q=legacy.example.com");

  await expect(overall(page)).toHaveText("Overall: High");
  await expect(report(page).getByRole("heading", { level: 2, name: "Only weak algorithms offered for some parts" })).toBeVisible();
  const weak = report(page).locator("article").filter({ hasText: "Only weak host key algorithms offered" });
  await expect(weak.locator("span").first()).toHaveText("High");
});

// Server messages as src/lib/net/ produces them. Kinds without client text show the server's message.
const errors = [
  ["invalid", 400, "Enter a hostname, not a URL.", "Enter a hostname, not a URL."],
  ["blocked", 403, "Blocked.", "This host points to a private or reserved address"],
  ["not-found", 404, "No such host.", "This name has no IPv4 or IPv6 address in DNS."],
  ["refused", 502, "Refused.", "The server refused the connection on port 22."],
  ["network", 502, "The server did not answer like an SSH server.", "The server did not answer like an SSH server."],
  ["timeout", 504, "Timed out.", "The server did not answer on port 22 in time."],
  ["internal", 500, "The check failed. Try again later.", "Something went wrong while checking the server. Try again later."],
] as const;

for (const [kind, status, message, text] of errors) {
  test(`shows the ${kind} error without a report`, async ({ page }) => {
    await mockEndpoint(page, "/api/ssh/", { status, body: { error: { kind, message } } });
    await page.goto("/check/ssh-servers/#q=ssh.example.com");
    await expect(page.locator("#state-error")).toBeVisible();
    await expect(page.locator("#state-error [data-error-message]")).toContainText(text);
    await expect(report(page)).toBeHidden();
    await expect(report(page)).toBeEmpty();
  });
}

test("a platform error page that is not JSON shows the fallback message", async ({ page }) => {
  await mockEndpoint(page, "/api/ssh/", (route) => route.fulfill({ status: 502, contentType: "text/html", body: "<h1>Bad Gateway</h1>" }));
  await page.goto("/check/ssh-servers/#q=ssh.example.com");
  await expect(page.locator("#state-error [data-error-message]")).toHaveText("Something went wrong while checking the server. Try again later.");
});
