// Reads public SSH and GPG keys from the GitHub REST API (4 requests per check).

import { fetchJson, PAGE_SIZE, ScanError, type AccountScan, type GpgKeyEntry } from "./scan";

const API = "https://api.github.com";

// GitHub usernames: 1-39 chars, alphanumeric or single hyphens, no leading/trailing hyphen.
const USERNAME = /^[a-z\d](?:[a-z\d]|-(?=[a-z\d])){0,38}$/i;

export const isValidUsername = (name: string) => USERNAME.test(name);

interface GitHubUser {
  login: string;
  name: string | null;
  avatar_url: string;
  html_url: string;
}

interface GitHubKey {
  id: number;
  key: string;
}

interface GitHubGpgKey {
  raw_key: string | null;
  expires_at: string | null;
  revoked: boolean;
}

const toGpg = (k: GitHubGpgKey, now: Date): GpgKeyEntry => ({
  armored: k.raw_key,
  ...((k.revoked || (k.expires_at !== null && new Date(k.expires_at) <= now)) && { inactive: true }),
});

function rateLimitMessage(res: Response): string | undefined {
  if ((res.status !== 403 && res.status !== 429) || res.headers.get("x-ratelimit-remaining") !== "0") return undefined;
  const reset = Number(res.headers.get("x-ratelimit-reset"));
  const when = reset ? ` Try again after ${new Date(reset * 1000).toLocaleTimeString()}.` : "";
  return `GitHub allows 60 requests per hour from your network, and that limit is used up. Each check uses 4 requests.${when}`;
}

const get = <T>(path: string) =>
  fetchJson<T>(API + path, { service: "GitHub", headers: { Accept: "application/vnd.github+json" }, rateLimitMessage });

export async function scanGitHubUser(username: string, now = new Date()): Promise<AccountScan> {
  if (!isValidUsername(username)) throw new ScanError("invalid", "That is not a valid GitHub username.");
  const u = encodeURIComponent(username);
  const [user, authKeys, signingKeys, gpgKeys] = await Promise.all([
    get<GitHubUser>(`/users/${u}`),
    get<GitHubKey[]>(`/users/${u}/keys?per_page=${PAGE_SIZE}`),
    get<GitHubKey[]>(`/users/${u}/ssh_signing_keys?per_page=${PAGE_SIZE}`),
    get<GitHubGpgKey[]>(`/users/${u}/gpg_keys?per_page=${PAGE_SIZE}`),
  ]);
  const avatar = new URL(user.avatar_url);
  avatar.searchParams.set("s", "160");
  return {
    user: { login: user.login, name: user.name, avatarUrl: avatar.href, profileUrl: user.html_url },
    keys: [
      ...authKeys.map((k) => ({ key: k.key, use: "Authentication" as const })),
      ...signingKeys.map((k) => ({ key: k.key, use: "Signing" as const })),
    ],
    gpgKeys: gpgKeys.map((k) => toGpg(k, now)),
    truncated: [authKeys, signingKeys, gpgKeys].some((l) => l.length >= PAGE_SIZE),
  };
}
