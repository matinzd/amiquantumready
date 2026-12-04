// Real checks through our endpoints. Results depend on the servers checked;
// expectations match what they offered in December 2026.
// The checked value goes in #q=, as the search form sends it.

import { expect, test, type Page } from "@playwright/test";

const report = (page: Page) => page.locator("#state-report");
const stat = (page: Page, label: string) => report(page).locator(`p:text-is("${label}") + p`);

test("cloudflare.com uses X25519MLKEM768", async ({ page }) => {
  await page.goto("/check/websites/#q=cloudflare.com");
  await expect(stat(page, "Key exchange")).toHaveText("X25519MLKEM768");
  await expect(report(page).getByRole("heading", { level: 2 }).first()).toHaveText("Uses post-quantum key exchange");
  // The server sends a cross-signed GTS Root R4; the path ends at the store's self-signed one.
  const root = report(page).getByRole("list", { name: "Certificate chain, from the root to the server certificate" }).locator(":scope > li").first();
  await expect(root.locator("h3")).toHaveText("Root:GTS Root R4");
  await expect(root).toContainText("From our trust store");
});

test("amazon.com uses classical key exchange", async ({ page }) => {
  await page.goto("/check/websites/#q=amazon.com");
  await expect(report(page).getByRole("heading", { level: 2 }).first()).toHaveText("No post-quantum key exchange");
  await expect(stat(page, "Key exchange")).not.toHaveText(/MLKEM/i);
  await expect(report(page)).toContainText("harvest now, decrypt later");
});

for (const host of ["github.com", "gitlab.com"]) {
  test(`${host} offers post-quantum SSH key exchange`, async ({ page }) => {
    await page.goto(`/check/ssh-servers/#q=${host}`);
    await expect(stat(page, "Post-quantum key exchange")).toHaveText("Offered");
    await expect(report(page).locator("li", { hasText: "mlkem768x25519-sha256" })).toContainText("Post-quantum hybrid");
  });
}

for (const check of ["websites", "ssh-servers"]) {
  test(`${check}: 127.0.0.1 is blocked`, async ({ page }) => {
    await page.goto(`/check/${check}/#q=127.0.0.1`);
    await expect(page.locator("#state-error [data-error-message]")).toContainText("private or reserved address");
    await expect(report(page)).toBeEmpty();
  });
}

// Vercel functions have no IPv6 egress, so this message appears only on a
// deployment. A local machine with IPv6 would connect instead.
for (const check of ["websites", "ssh-servers"]) {
  test(`${check}: an IPv6-only host (ipv6.google.com) explains why it cannot be checked`, async ({ page }) => {
    test.skip(!process.env.BASE_URL, "Needs a deployment without IPv6 egress (set BASE_URL).");
    await page.goto(`/check/${check}/#q=ipv6.google.com`);
    await expect(page.locator("#state-error [data-error-message]")).toHaveText("This host has only IPv6 addresses, and our server cannot reach IPv6 yet.");
    await expect(report(page)).toBeEmpty();
  });
}
