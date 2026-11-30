import { afterEach, describe, expect, it, vi } from "vitest";
import { scanGitHubUser } from "../src/lib/github";
import { isValidGitLabUsername, scanGitLabUser } from "../src/lib/gitlab";
import { lookupEmailKey } from "../src/lib/keyserver";
import { ScanError } from "../src/lib/scan";

type Route = { status?: number; body?: unknown; headers?: Record<string, string> };

/** Stubs fetch with responses keyed by a substring of the URL. */
function mockFetch(routes: Record<string, Route | "network-error">) {
  const fn = vi.fn(async (url: string) => {
    const match = Object.keys(routes)
      .sort((a, b) => b.length - a.length)
      .find((k) => url.includes(k));
    const r = match ? routes[match] : { status: 404, body: {} };
    if (r === "network-error") throw new TypeError("Failed to fetch");
    return new Response(JSON.stringify(r.body ?? {}), { status: r.status ?? 200, headers: r.headers });
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

const ED = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP7Z2VY0c1ExMh0mS+sJ0Cb7OGM9Y1tO5hPS2vR0Cz6x";
const RSA = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQC=";

const expectError = async (p: Promise<unknown>, kind: string) => {
  const e = await p.catch((err) => err);
  expect(e).toBeInstanceOf(ScanError);
  expect((e as ScanError).kind).toBe(kind);
  return e as ScanError;
};

afterEach(() => vi.unstubAllGlobals());

describe("scanGitHubUser", () => {
  const user = { login: "octo", name: "Octo Cat", avatar_url: "https://avatars.githubusercontent.com/u/1?v=4", html_url: "https://github.com/octo" };

  it("maps authentication and signing keys and sizes the avatar", async () => {
    mockFetch({
      "/users/octo": { body: user },
      "/users/octo/keys": { body: [{ id: 1, key: ED }] },
      "/users/octo/ssh_signing_keys": { body: [{ id: 2, key: RSA }] },
      "/users/octo/gpg_keys": {
        body: [
          { raw_key: "ARMORED-1", expires_at: null, revoked: false },
          { raw_key: "ARMORED-2", expires_at: "2024-01-01T00:00:00Z", revoked: false },
          { raw_key: "ARMORED-3", expires_at: null, revoked: true },
          { raw_key: null, expires_at: null, revoked: false },
        ],
      },
    });
    const scan = await scanGitHubUser("octo", new Date("2026-11-30T00:00:00Z"));
    expect(scan.keys).toEqual([
      { key: ED, use: "Authentication" },
      { key: RSA, use: "Signing" },
    ]);
    expect(scan.user).toEqual({ login: "octo", name: "Octo Cat", avatarUrl: "https://avatars.githubusercontent.com/u/1?v=4&s=160", profileUrl: "https://github.com/octo" });
    expect(scan.truncated).toBe(false);
    expect(scan.gpgKeys).toEqual([{ armored: "ARMORED-1" }, { armored: "ARMORED-2", inactive: true }, { armored: "ARMORED-3", inactive: true }, { armored: null }]);
  });

  it("flags a full page of keys as truncated", async () => {
    mockFetch({
      "/users/octo": { body: user },
      "/users/octo/keys": { body: Array.from({ length: 100 }, (_, i) => ({ id: i, key: ED })) },
      "/users/octo/ssh_signing_keys": { body: [] },
      "/users/octo/gpg_keys": { body: [] },
    });
    expect((await scanGitHubUser("octo")).truncated).toBe(true);
  });

  it("reports unknown users", async () => {
    mockFetch({ "/users/": { status: 404, body: { message: "Not Found" } } });
    await expectError(scanGitHubUser("nobody"), "not-found");
  });

  it("reports the rate limit with the reset time", async () => {
    mockFetch({ "/users/": { status: 403, body: {}, headers: { "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1800000000" } } });
    const e = await expectError(scanGitHubUser("octo"), "rate-limit");
    expect(e.message).toMatch(/60 requests per hour/);
  });

  it("treats other 403s as API errors", async () => {
    mockFetch({ "/users/": { status: 403, body: {}, headers: { "x-ratelimit-remaining": "12" } } });
    await expectError(scanGitHubUser("octo"), "api");
  });

  it("reports network failures", async () => {
    mockFetch({ "/users/": "network-error" });
    await expectError(scanGitHubUser("octo"), "network");
  });

  it("rejects invalid usernames without calling the API", async () => {
    const fetch = mockFetch({});
    await expectError(scanGitHubUser("bad--name"), "invalid");
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe("scanGitLabUser", () => {
  const user = { id: 1, username: "fox", name: "Fox", avatar_url: null, web_url: "https://gitlab.com/fox" };
  const now = new Date("2026-11-30T00:00:00Z");

  it("maps usage types to uses and marks expired keys", async () => {
    mockFetch({
      "/users?username=fox": { body: [user] },
      "/users/fox/keys": {
        body: [
          { key: ED, usage_type: "auth_and_signing", expires_at: null },
          { key: RSA, usage_type: "signing", expires_at: "2025-01-01T00:00:00.000Z" },
          { key: ED, usage_type: "auth", expires_at: "2027-01-01T00:00:00.000Z" },
        ],
      },
      "/users/1/gpg_keys": { body: [{ id: 9, key: "ARMORED" }] },
    });
    const scan = await scanGitLabUser("fox", now);
    expect(scan.keys).toEqual([
      { key: ED, use: "Authentication" },
      { key: ED, use: "Signing" },
      { key: RSA, use: "Signing", expired: true },
      { key: ED, use: "Authentication" },
    ]);
    expect(scan.user).toEqual({ login: "fox", name: "Fox", avatarUrl: null, profileUrl: "https://gitlab.com/fox" });
    expect(scan.gpgKeys).toEqual([{ armored: "ARMORED" }]);
  });

  it("asks for 100 keys per page", async () => {
    const fetch = mockFetch({ "/users?username=fox": { body: [user] }, "/users/fox/keys": { body: [] }, "/users/1/gpg_keys": { body: [] } });
    await scanGitLabUser("fox", now);
    const urls = fetch.mock.calls.map((c) => c[0]);
    expect(urls).toContain("https://gitlab.com/api/v4/users/fox/keys?per_page=100");
    expect(urls).toContain("https://gitlab.com/api/v4/users/1/gpg_keys?per_page=100");
  });

  it("reports unknown users from an empty lookup", async () => {
    mockFetch({ "/users?username=": { body: [] }, "/keys": { body: [] } });
    await expectError(scanGitLabUser("nobody", now), "not-found");
  });

  it("does not request keys for an unknown user", async () => {
    const fetch = mockFetch({ "/users?username=": { body: [] } });
    const e = await expectError(scanGitLabUser("nobody", now), "not-found");
    expect(e.message).toMatch(/GitLab/);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("reports the rate limit on 429", async () => {
    mockFetch({ "/users": { status: 429, body: {} } });
    const e = await expectError(scanGitLabUser("fox", now), "rate-limit");
    expect(e.message).toMatch(/GitLab is limiting requests/);
  });

  it.each(["fox", "a", "first.last", "under_score", "x-y", "_lead"])("accepts %s", (u) => expect(isValidGitLabUsername(u)).toBe(true));
  it.each(["", "-lead", "trail.", "repo.git", "feed.atom", "a b", "a/b", "../x"])("rejects %s", (u) =>
    expect(isValidGitLabUsername(u)).toBe(false),
  );
});

describe("lookupEmailKey", () => {
  it("returns the armored key", async () => {
    const fetch = mockFetch({ "/vks/v1/by-email/": { body: "ARMOR" } });
    expect(await lookupEmailKey("a@example.org")).toBe('"ARMOR"');
    expect(fetch.mock.calls[0][0]).toBe("https://keys.openpgp.org/vks/v1/by-email/a%40example.org");
  });

  it("reports addresses without a verified key", async () => {
    mockFetch({ "/vks/": { status: 404, body: "No key found" } });
    await expectError(lookupEmailKey("a@example.org"), "not-found");
  });

  it.each(["", "no-at-sign", "a@b", "a b@example.org", "@example.org"])("rejects %j without a request", async (e) => {
    const fetch = mockFetch({});
    await expectError(lookupEmailKey(e), "invalid");
    expect(fetch).not.toHaveBeenCalled();
  });
});
