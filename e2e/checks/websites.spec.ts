import type { Page } from "@playwright/test";
import { TLS_AMAZON, TLS_CLOUDFLARE } from "../fixtures";
import { expect, mockEndpoint, overall, test } from "../test";

const report = (page: Page) => page.locator("#state-report");
/** The value of a stat box such as "Key exchange". */
const stat = (page: Page, label: string) => report(page).locator(`p:text-is("${label}") + p`);

test("a post-quantum site with an ECDSA chain", async ({ page }) => {
  const requests = await mockEndpoint(page, "/api/tls/", { body: { result: TLS_CLOUDFLARE } });
  await page.goto("/check/websites/?q=cloudflare.com");

  await expect(overall(page)).toHaveText("Overall: Moderate");
  await expect(report(page).getByRole("heading", { level: 2, name: "Uses post-quantum key exchange" })).toBeVisible();
  await expect(stat(page, "Key exchange")).toHaveText("X25519MLKEM768");
  await expect(stat(page, "TLS version")).toHaveText("TLS 1.3");
  await expect(stat(page, "Cipher suite")).toHaveText("TLS_AES_256_GCM_SHA384");

  const findings = report(page).locator("article h3");
  await expect(findings).toHaveText(["Certificates a future quantum computer could forge", "Post-quantum key exchange"]);
  const rows = report(page).locator("tbody tr");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("cloudflare.com");
  await expect(rows.nth(0)).toContainText("ECDSA P-256");
  await expect(rows.nth(2)).toContainText("GTS Root R4");
  await expect(page.locator("#state-error")).toBeHidden();

  // The hostname goes only in the POST body, never in the request URL.
  expect(requests).toHaveLength(1);
  expect(requests[0].method).toBe("POST");
  expect(requests[0].body).toEqual({ host: "cloudflare.com" });
  expect(new URL(requests[0].url).pathname).toBe("/api/tls/");
  expect(requests[0].url).not.toContain("cloudflare");
});

test("a classical site with an RSA 2048 chain", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_AMAZON } });
  await page.goto("/check/websites/?q=amazon.com");

  await expect(overall(page)).toHaveText("Overall: Moderate");
  await expect(report(page).getByRole("heading", { level: 2, name: "No post-quantum key exchange" })).toBeVisible();
  await expect(stat(page, "Key exchange")).toHaveText("X25519");
  await expect(report(page).locator("article").filter({ hasText: "No post-quantum key exchange" })).toContainText("harvest now, decrypt later");
  await expect(report(page).locator("tbody tr").first()).toContainText("RSA 2048-bit");
});

const errors = [
  ["invalid", 400, "Enter a hostname such as example.com, without https:// or a port."],
  ["blocked", 403, "This host points to a private or reserved address"],
  ["not-found", 404, "This name has no address in DNS. Check the spelling."],
  ["refused", 502, "The server refused a connection on port 443."],
  // No client text for "network": the server's message is shown.
  ["network", 502, "The server on port 443 did not answer with TLS."],
  ["timeout", 504, "The server did not answer within 8 seconds."],
  ["internal", 500, "Something went wrong on our side. Try again later."],
] as const;

for (const [kind, status, text] of errors) {
  test(`shows the ${kind} error without a report`, async ({ page }) => {
    await mockEndpoint(page, "/api/tls/", { status, body: { error: { kind, message: "The server on port 443 did not answer with TLS." } } });
    await page.goto("/check/websites/?q=example.com");
    await expect(page.locator("#state-error")).toBeVisible();
    await expect(page.locator("#state-error [data-error-message]")).toContainText(text);
    await expect(report(page)).toBeHidden();
    await expect(report(page)).toBeEmpty();
  });
}

test("a platform error page that is not JSON shows the generic message", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", (route) => route.fulfill({ status: 504, contentType: "text/html", body: "<h1>504 Gateway Timeout</h1>" }));
  await page.goto("/check/websites/?q=example.com");
  await expect(page.locator("#state-error [data-error-message]")).toHaveText("Something went wrong while checking the website. Try again later.");
  await expect(report(page)).toBeEmpty();
});

test("a lost connection to our server", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", (route) => route.abort("connectionreset"));
  await page.goto("/check/websites/?q=example.com");
  await expect(page.locator("#state-error [data-error-message]")).toHaveText("Could not reach our server. Check your connection and try again.");
});
