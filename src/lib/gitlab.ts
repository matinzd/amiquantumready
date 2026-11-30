// Reads public SSH and GPG keys from the gitlab.com REST API (3 requests per check).
// Self-managed GitLab servers are not covered.

import { fetchJson, PAGE_SIZE, ScanError, type AccountKey, type AccountScan } from "./scan";

const API = "https://gitlab.com/api/v4";

// Kept loose on purpose: the API reports unknown users. GitLab usernames use
// letters, digits, "_", "-" and ".", and cannot end with ".", ".git" or ".atom".
export const isValidGitLabUsername = (name: string) =>
  /^[a-z\d_][a-z\d_.-]{0,254}$/i.test(name) && !/(\.|\.git|\.atom)$/i.test(name);

interface GitLabUser {
  id: number;
  username: string;
  name: string | null;
  avatar_url: string | null;
  web_url: string;
}

interface GitLabKey {
  key: string;
  usage_type?: "auth" | "signing" | "auth_and_signing";
  expires_at: string | null;
}

const get = <T>(path: string) => fetchJson<T>(API + path, { service: "GitLab" });

function toKeys(k: GitLabKey, now: Date): AccountKey[] {
  const expired = k.expires_at !== null && new Date(k.expires_at) <= now;
  const uses: AccountKey["use"][] =
    k.usage_type === "signing" ? ["Signing"] : k.usage_type === "auth_and_signing" ? ["Authentication", "Signing"] : ["Authentication"];
  return uses.map((use) => ({ key: k.key, use, ...(expired && { expired }) }));
}

export async function scanGitLabUser(username: string, now = new Date()): Promise<AccountScan> {
  if (!isValidGitLabUsername(username)) throw new ScanError("invalid", "That is not a valid GitLab username.");
  const u = encodeURIComponent(username);
  // The GPG key endpoint needs the numeric user ID, so look the user up first.
  const user = (await get<GitLabUser[]>(`/users?username=${u}`))[0];
  if (!user) throw new ScanError("not-found", "No GitLab user exists with that username.");
  const [keys, gpgKeys] = await Promise.all([
    get<GitLabKey[]>(`/users/${u}/keys?per_page=${PAGE_SIZE}`),
    get<{ key: string }[]>(`/users/${user.id}/gpg_keys?per_page=${PAGE_SIZE}`),
  ]);
  return {
    user: { login: user.username, name: user.name, avatarUrl: user.avatar_url, profileUrl: user.web_url },
    keys: keys.flatMap((k) => toKeys(k, now)),
    gpgKeys: gpgKeys.map((k) => ({ armored: k.key })),
    truncated: keys.length >= PAGE_SIZE || gpgKeys.length >= PAGE_SIZE,
  };
}
