// Happy-path mocks for every check, so a test can open any report page.

import type { Page } from "@playwright/test";
import {
  DNSKEY_CLOUDFLARE,
  DNSKEY_VERISIGN,
  dnskeyAnswer,
  GITHUB_USER,
  GITLAB_USER,
  PGP_ED25519,
  PGP_RSA_3072,
  SSH_ED25519,
  SSH_GITHUB,
  SSH_RSA_2048,
  TLS_CLOUDFLARE,
  TRACE_PQ,
} from "./fixtures";
import { mockEndpoint, mockJson } from "./test";

const CORS = { "access-control-allow-origin": "*" };

export const mockGitHub = async (page: Page) => {
  await mockJson(page, "https://api.github.com/users/octo", GITHUB_USER);
  await mockJson(page, "https://api.github.com/users/octo/keys?per_page=100", [{ id: 1, key: SSH_ED25519 }]);
  await mockJson(page, "https://api.github.com/users/octo/ssh_signing_keys?per_page=100", [{ id: 2, key: SSH_RSA_2048 }]);
  await mockJson(page, "https://api.github.com/users/octo/gpg_keys?per_page=100", [{ raw_key: PGP_RSA_3072, expires_at: null, revoked: false }]);
};

export const mockGitLab = async (page: Page) => {
  await mockJson(page, "https://gitlab.com/api/v4/users?username=fox", [GITLAB_USER]);
  await mockJson(page, "https://gitlab.com/api/v4/users/fox/keys?per_page=100", [{ key: SSH_ED25519, usage_type: "auth_and_signing", expires_at: null }]);
  await mockJson(page, "https://gitlab.com/api/v4/users/42/gpg_keys?per_page=100", [{ key: PGP_ED25519 }]);
};

export const mockEmail = (page: Page) =>
  page.route("https://keys.openpgp.org/vks/v1/by-email/alice%40example.org", (route) =>
    route.fulfill({ contentType: "application/pgp-keys", headers: CORS, body: PGP_RSA_3072 }),
  );

/** cloudflare.com, signed with ECDSA P-256, under a .com and root zone. */
export const mockDns = (page: Page) => {
  const zones: Record<string, unknown> = {
    "cloudflare.com|DNSKEY": dnskeyAnswer("cloudflare.com", DNSKEY_CLOUDFLARE),
    "com|DNSKEY": dnskeyAnswer("com", DNSKEY_CLOUDFLARE),
    ".|DNSKEY": dnskeyAnswer("", DNSKEY_VERISIGN),
  };
  return page.route("https://dns.google/resolve?**", (route) => {
    const u = new URL(route.request().url());
    const body = zones[`${u.searchParams.get("name")}|${u.searchParams.get("type")}`] ?? { Status: 0 };
    return route.fulfill({ contentType: "application/json", headers: CORS, body: JSON.stringify(body) });
  });
};

export const mockTrace = (page: Page, kex = "X25519MLKEM768") =>
  page.route("https://pq.cloudflareresearch.com/cdn-cgi/trace", (route) =>
    route.fulfill({ contentType: "text/plain", headers: CORS, body: TRACE_PQ.replace("X25519MLKEM768", kex) }),
  );

/** Every check page, with a URL that renders a report once `mockAll` is in place. */
export const REPORTS = [
  "/check/github/#q=octo",
  "/check/gitlab/#q=fox",
  "/check/email/#q=alice@example.org",
  "/check/domain/#q=cloudflare.com",
  "/check/browser/",
  "/check/websites/#q=cloudflare.com",
  "/check/ssh-servers/#q=github.com",
];

/** Pages without a report. The 404 page is served for any unknown path. */
export const PAGES = [
  "/",
  "/learn/",
  "/news/",
  "/news/chrome-p256-ca-distrust/",
  "/news/tailscale-pq-wireguard/",
  "/privacy/",
  "/check/other/",
  "/no-such-page/",
];

export async function mockAll(page: Page) {
  await mockGitHub(page);
  await mockGitLab(page);
  await mockEmail(page);
  await mockDns(page);
  await mockTrace(page);
  await mockEndpoint(page, "/api/tls/", { body: { result: TLS_CLOUDFLARE } });
  await mockEndpoint(page, "/api/ssh/", { body: { result: SSH_GITHUB } });
}
