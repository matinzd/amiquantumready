// Errors that come from the platform or the network, shared by both server checks.

import { expect, mockEndpoint, test } from "../test";

const CHECKS = [
  ["websites", "/api/tls/"],
  ["ssh-servers", "/api/ssh/"],
] as const;

// The Vercel Firewall rate limit (20 checks per minute per IP) answers 429, and its body may be HTML.
const RATE_LIMIT_PAGE = "<!doctype html><title>429: TOO_MANY_REQUESTS</title><h1>Too many requests</h1>";
// What src/lib/net/connect.ts sends for a host with only AAAA records.
const IPV6_ONLY = "This host has only IPv6 addresses, and our server cannot reach IPv6 yet.";

for (const [check, api] of CHECKS) {
  test(`${check}: a 429 with an HTML body shows the rate-limit message`, async ({ page }) => {
    await mockEndpoint(page, api, (route) => route.fulfill({ status: 429, contentType: "text/html", body: RATE_LIMIT_PAGE }));
    await page.goto(`/check/${check}/#q=example.com`);
    await expect(page.locator("#state-error [data-error-message]")).toHaveText("Too many checks from your network. Wait a minute, then try again.");
    await expect(page.locator("#state-report")).toBeEmpty();
  });

  test(`${check}: a 429 with a JSON body also shows the rate-limit message`, async ({ page }) => {
    await mockEndpoint(page, api, { status: 429, body: { error: { code: "429", message: "Rate limited" } } });
    await page.goto(`/check/${check}/#q=example.com`);
    await expect(page.locator("#state-error [data-error-message]")).toHaveText("Too many checks from your network. Wait a minute, then try again.");
  });

  test(`${check}: an IPv6-only host shows why it cannot be checked`, async ({ page }) => {
    await mockEndpoint(page, api, { status: 502, body: { error: { kind: "network", message: IPV6_ONLY } } });
    await page.goto(`/check/${check}/#q=ipv6.google.com`);
    await expect(page.locator("#state-error [data-error-message]")).toHaveText(IPV6_ONLY);
    await expect(page.locator("#state-report")).toBeEmpty();
  });
}
