// Reads public data from the GitHub REST API. Runs in the visitor's browser,
// so requests count against the visitor's own unauthenticated rate limit
// and no scan data passes through our server.

const API = "https://api.github.com";

// GitHub usernames: 1-39 chars, alphanumeric or single hyphens, no leading/trailing hyphen.
const USERNAME = /^[a-z\d](?:[a-z\d]|-(?=[a-z\d])){0,38}$/i;

export const isValidUsername = (name: string) => USERNAME.test(name);

export interface GitHubUser {
  login: string;
  name: string | null;
  avatar_url: string;
  html_url: string;
}

export interface GitHubKey {
  id: number;
  key: string;
}

export interface GitHubScan {
  user: GitHubUser;
  authKeys: GitHubKey[];
  signingKeys: GitHubKey[];
}

export type ScanErrorKind = "invalid" | "not-found" | "rate-limit" | "network" | "api";

export class ScanError extends Error {
  constructor(
    readonly kind: ScanErrorKind,
    message: string,
  ) {
    super(message);
  }
}

async function get<T>(path: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(API + path, { headers: { Accept: "application/vnd.github+json" } });
  } catch {
    throw new ScanError("network", "Could not reach GitHub. Check your connection and try again.");
  }
  if (res.ok) return res.json() as Promise<T>;
  if (res.status === 404) throw new ScanError("not-found", "No GitHub user exists with that username.");
  if ((res.status === 403 || res.status === 429) && res.headers.get("x-ratelimit-remaining") === "0") {
    const reset = Number(res.headers.get("x-ratelimit-reset"));
    const when = reset ? ` Try again after ${new Date(reset * 1000).toLocaleTimeString()}.` : "";
    throw new ScanError("rate-limit", `GitHub allows 60 requests per hour from your network, and that limit is used up. Each check uses 3 requests.${when}`);
  }
  throw new ScanError("api", `GitHub returned an error (HTTP ${res.status}). Try again later.`);
}

export async function scanGitHubUser(username: string): Promise<GitHubScan> {
  if (!isValidUsername(username)) throw new ScanError("invalid", "That is not a valid GitHub username.");
  const u = encodeURIComponent(username);
  const [user, authKeys, signingKeys] = await Promise.all([
    get<GitHubUser>(`/users/${u}`),
    get<GitHubKey[]>(`/users/${u}/keys?per_page=100`),
    get<GitHubKey[]>(`/users/${u}/ssh_signing_keys?per_page=100`),
  ]);
  return { user, authKeys, signingKeys };
}
