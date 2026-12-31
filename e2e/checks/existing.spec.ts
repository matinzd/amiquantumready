// Smoke tests for the client-side checks, with the third-party APIs mocked.

import type { Page } from "@playwright/test";
import { TRACE_PQ } from "../fixtures";
import { mockDns, mockEmail, mockGitHub, mockGitLab, mockTrace } from "../scenarios";
import { expect, mockJson, overall, test } from "../test";

const report = (page: Page) => page.locator("#state-report");
const rowsOf = (page: Page, table: string) => report(page).locator("section", { has: page.getByRole("heading", { name: table, exact: true }) }).locator("tbody tr");

test("GitHub account", async ({ page }) => {
  await mockGitHub(page);
  await page.goto("/check/github/#q=octo");

  await expect(overall(page)).toHaveText("Overall: High");
  await expect(report(page).getByRole("heading", { level: 2 }).first()).toHaveText("Keys the U.S. government says to replace quickly");
  await expect(report(page).getByText("@octo · Octo Cat")).toBeVisible();
  const ssh = rowsOf(page, "SSH keys");
  await expect(ssh).toHaveCount(2);
  await expect(ssh.nth(0)).toContainText("Ed25519");
  await expect(ssh.nth(0).locator("span")).toHaveText("High");
  await expect(ssh.nth(1)).toContainText("RSA 2048");
  await expect(ssh.nth(1).locator("span")).toHaveText("Moderate");
  await expect(report(page)).toContainText("ssh-keygen -t ecdsa -b 384");
  await expect(rowsOf(page, "GPG keys").first()).toContainText("RSA 3072");
});

test("GitHub user that does not exist", async ({ page }) => {
  await mockJson(page, /^https:\/\/api\.github\.com\/users\/nobody/, { message: "Not Found" }, 404);
  await page.goto("/check/github/#q=nobody");
  await expect(page.locator("#state-error [data-error-message]")).toHaveText("No GitHub user exists with that username.");
  await expect(report(page)).toBeEmpty();
});

test("GitLab account", async ({ page }) => {
  await mockGitLab(page);
  await page.goto("/check/gitlab/#q=fox");

  await expect(overall(page)).toHaveText("Overall: High");
  await expect(report(page).getByRole("heading", { level: 2 }).first()).toHaveText("Keys the U.S. government says to replace quickly");
  const ssh = rowsOf(page, "SSH keys");
  await expect(ssh).toHaveCount(1);
  await expect(ssh).toContainText("Authentication, Signing");
  await expect(rowsOf(page, "GPG keys").first()).toContainText("Ed25519");
});

test("email PGP key", async ({ page }) => {
  await mockEmail(page);
  await page.goto("/check/email/#q=alice@example.org");

  await expect(overall(page)).toHaveText("Overall: Moderate");
  await expect(report(page).getByRole("heading", { level: 2 }).first()).toHaveText("Quantum-vulnerable PGP key");
  await expect(report(page).getByText("alice@example.org", { exact: true })).toBeVisible();
  await expect(report(page).locator("tbody tr").first()).toContainText("RSA 3072");
});

test("domain DNSSEC", async ({ page }) => {
  await mockDns(page);
  await page.goto("/check/domain/#q=cloudflare.com");

  await expect(overall(page)).toHaveText("Overall: High");
  await expect(report(page).getByRole("heading", { level: 2 }).first()).toHaveText("DNSSEC keys the U.S. government says to replace quickly");
  await expect(report(page).getByText("Enabled", { exact: true })).toBeVisible();
  await expect(report(page).locator("tbody tr")).toHaveCount(2);
  await expect(report(page).locator("tbody tr").first().locator("span")).toHaveText("High");
});

test("browser with post-quantum key exchange", async ({ page }) => {
  await mockTrace(page);
  await page.goto("/check/browser/");

  await expect(overall(page)).toHaveText("Overall: No findings");
  await expect(report(page).getByRole("heading", { level: 2 }).first()).toHaveText("Your browser uses post-quantum key exchange");
  await expect(report(page).getByText("X25519MLKEM768", { exact: true })).toBeVisible();
});

test("browser without post-quantum key exchange", async ({ page }) => {
  await mockTrace(page, "X25519");
  await page.goto("/check/browser/");
  await expect(overall(page)).toHaveText("Overall: High");
  await expect(report(page)).toContainText("harvest now, decrypt later");
  await expect(report(page)).toContainText("accelerated list");
  await expect(report(page).getByRole("listitem").first()).toContainText("Update your browser");
});

test("browser check shows the loading state while it runs", async ({ page }) => {
  let release!: () => void;
  const held = new Promise<void>((r) => (release = r));
  await page.route("https://pq.cloudflareresearch.com/cdn-cgi/trace", async (route) => {
    await held;
    await route.fulfill({ contentType: "text/plain", headers: { "access-control-allow-origin": "*" }, body: TRACE_PQ });
  });
  await page.goto("/check/browser/");
  await expect(page.getByText("Checking your connection…")).toBeVisible();
  release();
  await expect(overall(page)).toHaveText("Overall: No findings");
  await expect(page.locator("#state-loading")).toBeHidden();
});
