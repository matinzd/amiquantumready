import type { Page } from "@playwright/test";
import { TLS_AMAZON, TLS_CLOUDFLARE, TLS_SHA1_INTERMEDIATE, TLS_UNTRUSTED_ROOT } from "../fixtures";
import { expect, mockEndpoint, overall, test } from "../test";

const report = (page: Page) => page.locator("#state-report");
/** The value of a stat box such as "Key exchange". */
const stat = (page: Page, label: string) => report(page).locator(`p:text-is("${label}") + p`);
/** The certificate chain, root first. */
const chain = (page: Page) => report(page).getByRole("list", { name: "Certificate chain, from the root to the server certificate" }).locator(":scope > li");
/** A fact such as "Public key" in one certificate card. */
const fact = (item: ReturnType<typeof chain>, term: string) => item.locator(`dt:text-is("${term}") + dd`);

// The fixture certificates expire from late January 2027, so the clock is fixed.
test.beforeEach(async ({ page }) => {
  await page.clock.setFixedTime(new Date("2026-12-04T12:00:00Z"));
});

test("a post-quantum site with an ECDSA chain", async ({ page }) => {
  const requests = await mockEndpoint(page, "/api/tls/", { body: { result: TLS_CLOUDFLARE } });
  await page.goto("/check/websites/#q=cloudflare.com");

  await expect(overall(page)).toHaveText("Overall: High");
  await expect(report(page).getByRole("heading", { level: 2, name: "Uses post-quantum key exchange" })).toBeVisible();
  await expect(stat(page, "Key exchange")).toHaveText("X25519MLKEM768");
  await expect(stat(page, "TLS version")).toHaveText("TLS 1.3");
  await expect(stat(page, "Cipher suite")).toHaveText("TLS_AES_256_GCM_SHA384");

  const findings = report(page).locator("section", { has: page.getByRole("heading", { name: "Findings" }) }).locator("article h3");
  await expect(findings).toHaveText([
    "Certificate keys the U.S. government says to replace quickly",
    "Certificates a future quantum computer could forge",
    "Post-quantum key exchange",
  ]);
  // Root first, from the trust store; the server certificate last.
  const items = chain(page);
  await expect(items).toHaveCount(3);
  await expect(items.locator("h3")).toHaveText(["Root:GTS Root R4", "Intermediate:WE1", "Server certificate:cloudflare.com"]);
  await expect(items.nth(0)).toContainText("From our trust store");
  await expect(fact(items.nth(0), "Signature")).toHaveText("ECDSA with SHA-384 self-signature, not used for trust");
  await expect(fact(items.nth(1), "Signed by")).toHaveText("GTS Root R4");
  await expect(fact(items.nth(2), "Public key")).toHaveText("ECDSA P-256");
  await expect(items.nth(2)).toContainText("Sent by the server");
  await expect(items.locator("dt", { hasText: "Signed by" })).toHaveCount(2);
  await expect(report(page)).toContainText("The server also sent GTS Root R4 (signed by GlobalSign Root CA). It is not on this path, so it is not rated.");
  await expect(report(page).getByText("Expired")).toHaveCount(0);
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
  await page.goto("/check/websites/#q=amazon.com");

  await expect(overall(page)).toHaveText("Overall: High");
  await expect(report(page).getByRole("heading", { level: 2, name: "No post-quantum key exchange" })).toBeVisible();
  await expect(stat(page, "Key exchange")).toHaveText("X25519");
  await expect(report(page).locator("article").filter({ hasText: "No post-quantum key exchange" })).toContainText("accelerated list");
  await expect(report(page).locator("article").filter({ hasText: "No post-quantum key exchange" })).toContainText("harvest now, decrypt later");
  const items = chain(page);
  await expect(items).toHaveCount(3);
  await expect(fact(items.nth(0), "Public key")).toHaveText("RSA 2048-bit");
  await expect(items.nth(0)).toContainText("From our trust store");
  await expect(fact(items.nth(2), "Public key")).toHaveText("RSA 2048-bit");
});

test("a chain whose root is not found, with expired certificates", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_SHA1_INTERMEDIATE } });
  await page.goto("/check/websites/#q=sha1-intermediate.badssl.com");

  await expect(overall(page)).toHaveText("Overall: High");
  const items = chain(page);
  await expect(items).toHaveCount(3);
  await expect(items.nth(0).locator("h3")).toHaveText("Root not found");
  await expect(items.nth(0)).toContainText("The root that signed COMODO SSL CA is not in our trust store, and the server did not send it.");
  await expect(fact(items.nth(1), "Signature")).toHaveText("RSA with SHA-1");
  await expect(items.nth(1).getByText("High")).toBeVisible();
  await expect(fact(items.nth(1), "Valid")).toContainText("Expired");
  await expect(fact(items.nth(2), "Valid")).toContainText("Expired");
});

test("a root the server sent that is not in our trust store", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_UNTRUSTED_ROOT } });
  await page.goto("/check/websites/#q=untrusted-root.badssl.com");

  const items = chain(page);
  await expect(items).toHaveCount(2);
  await expect(items.nth(0).locator("h3")).toHaveText("Root:BadSSL Untrusted Root Certificate Authority");
  await expect(items.nth(0)).toContainText("Sent by the server, not in our trust store");
  await expect(fact(items.nth(0), "Signature")).not.toContainText("not used for trust");
  await expect(report(page)).not.toContainText("The root is trusted");
  await expect(report(page).locator("article", { hasText: "Certificate not trusted" })).toBeVisible();
});

test("says why the root's signature is not used, for a root in the trust store", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_AMAZON } });
  await page.goto("/check/websites/#q=amazon.com");
  await expect(report(page)).toContainText("The root is trusted because it is in the trust store, so its own signature is not used.");
});

test("shows that Chrome plans to distrust a chain with a P-256 CA key (cloudflare.com)", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_CLOUDFLARE } });
  await page.goto("/check/websites/#q=cloudflare.com");

  await expect(stat(page, "Chrome")).toHaveText("Affected: Chrome plans to stop trusting this chain on March 15, 2027");
  const card = report(page).locator("section", { has: page.getByRole("heading", { name: "Chrome and P-256 CA keys" }) });
  await expect(card).toContainText("Action needed by March 15, 2027");
  await expect(card).toContainText("based on the chain our check saw");
  await expect(card).toContainText("P-384, or RSA of at least 3072 bits");
  await expect(card.getByRole("link", { name: "Read more about the Chrome change" })).toHaveAttribute("href", "/news/chrome-p256-ca-distrust/");
  // Only the WE1 intermediate is tagged: the root is P-384 and the leaf key does not count.
  const items = chain(page);
  await expect(items.nth(1)).toContainText("P-256 CA key: Chrome distrust from March 15, 2027");
  await expect(items.nth(0)).not.toContainText("P-256 CA key");
  await expect(items.nth(2)).not.toContainText("P-256 CA key");
  // The P-256 keys are High because of the U.S. government statement, not because of Chrome.
  await expect(overall(page)).toHaveText("Overall: High");
  await expect(card).toContainText("the U.S. government named P-256 for accelerated replacement");
});

test("says Chrome's planned date has passed after March 15, 2027", async ({ page }) => {
  await page.clock.setFixedTime(new Date("2027-03-15T00:00:00Z"));
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_CLOUDFLARE } });
  await page.goto("/check/websites/#q=cloudflare.com");
  await expect(stat(page, "Chrome")).toHaveText("Affected: Chrome's planned date (March 15, 2027) has passed");
  await expect(chain(page).nth(1)).toContainText("P-256 CA key: Chrome's planned distrust date has passed");
  await expect(report(page).getByRole("heading", { name: "CA keys that Chrome 164 and later are expected to reject" })).toBeVisible();
  await expect(report(page)).not.toContainText("no longer trusts");
});

test("shows an RSA chain as not affected by the Chrome P-256 change (amazon.com)", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_AMAZON } });
  await page.goto("/check/websites/#q=amazon.com");
  await expect(stat(page, "Chrome")).toHaveText("Not affected by the P-256 change");
  await expect(report(page)).toContainText("No CA certificate in the chain our check saw has an ECDSA P-256 key.");
  await expect(report(page).getByRole("heading", { name: "Chrome and P-256 CA keys" })).toHaveCount(0);
  await expect(report(page)).not.toContainText("P-256 CA key");
});

test("cannot tell the Chrome status for a chain that does not validate", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_UNTRUSTED_ROOT } });
  await page.goto("/check/websites/#q=untrusted-root.badssl.com");
  await expect(report(page).locator('p:text-is("Chrome") + p')).toHaveText("Could not tell");
});

test("marks a certificate that expires soon", async ({ page }) => {
  await page.clock.setFixedTime(new Date("2027-01-25T00:00:00Z"));
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_CLOUDFLARE } });
  await page.goto("/check/websites/#q=cloudflare.com");
  // The cloudflare.com leaf is valid to 2027-02-01T23:47:08Z.
  await expect(fact(chain(page).nth(2), "Valid")).toContainText("Expires in 8 days");
  await expect(fact(chain(page).nth(1), "Valid")).not.toContainText("Expires");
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
    await page.goto("/check/websites/#q=example.com");
    await expect(page.locator("#state-error")).toBeVisible();
    await expect(page.locator("#state-error [data-error-message]")).toContainText(text);
    await expect(report(page)).toBeHidden();
    await expect(report(page)).toBeEmpty();
  });
}

test("a platform error page that is not JSON shows the generic message", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", (route) => route.fulfill({ status: 504, contentType: "text/html", body: "<h1>504 Gateway Timeout</h1>" }));
  await page.goto("/check/websites/#q=example.com");
  await expect(page.locator("#state-error [data-error-message]")).toHaveText("Something went wrong while checking the website. Try again later.");
  await expect(report(page)).toBeEmpty();
});

test("a lost connection to our server", async ({ page }) => {
  await mockEndpoint(page, "/api/tls/", (route) => route.abort("connectionreset"));
  await page.goto("/check/websites/#q=example.com");
  await expect(page.locator("#state-error [data-error-message]")).toHaveText("Could not reach our server. Check your connection and try again.");
});
