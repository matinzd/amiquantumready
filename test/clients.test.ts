import { afterEach, describe, expect, it, vi } from "vitest";
import { scanGitHubUser } from "../src/lib/github";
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
    });
    const scan = await scanGitHubUser("octo");
    expect(scan.keys).toEqual([
      { key: ED, use: "Authentication" },
      { key: RSA, use: "Signing" },
    ]);
    expect(scan.user).toEqual({ login: "octo", name: "Octo Cat", avatarUrl: "https://avatars.githubusercontent.com/u/1?v=4&s=160", profileUrl: "https://github.com/octo" });
    expect(scan.truncated).toBe(false);
  });

  it("flags a full page of keys as truncated", async () => {
    mockFetch({
      "/users/octo": { body: user },
      "/users/octo/keys": { body: Array.from({ length: 100 }, (_, i) => ({ id: i, key: ED })) },
      "/users/octo/ssh_signing_keys": { body: [] },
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
