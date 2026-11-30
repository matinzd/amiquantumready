// Shared shape and HTTP handling for account checks on code hosts.
// Requests run in the visitor's browser, so they use the visitor's own API
// rate limit and no scan data passes through our server.

export const PAGE_SIZE = 100;

export type KeyUse = "Authentication" | "Signing";

export interface AccountKey {
  key: string;
  use: KeyUse;
  /** True when the host says the key has expired and can no longer be used. */
  expired?: boolean;
}

export interface GpgKeyEntry {
  /** ASCII-armored public key, or null when the host returned none. */
  armored: string | null;
  /** True when the host says the key has expired or was revoked. */
  inactive?: boolean;
}

export interface AccountScan {
  user: { login: string; name: string | null; avatarUrl: string | null; profileUrl: string };
  keys: AccountKey[];
  gpgKeys: GpgKeyEntry[];
  /** True when a key list was full, so some keys may be missing. */
  truncated: boolean;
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

interface FetchOptions {
  /** Service name used in error messages, e.g. "GitHub". */
  service: string;
  headers?: HeadersInit;
  /** Returns a rate-limit message when the response is a rate-limit error. */
  rateLimitMessage?: (res: Response) => string | undefined;
}

export async function fetchJson<T>(url: string, o: FetchOptions): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { headers: o.headers });
  } catch {
    throw new ScanError("network", `Could not reach ${o.service}. Check your connection and try again.`);
  }
  if (res.ok) return res.json() as Promise<T>;
  if (res.status === 404) throw new ScanError("not-found", `No ${o.service} user exists with that username.`);
  const limited =
    o.rateLimitMessage?.(res) ??
    (res.status === 429 ? `${o.service} is limiting requests from your network. Wait a minute and try again.` : undefined);
  if (limited) throw new ScanError("rate-limit", limited);
  throw new ScanError("api", `${o.service} returned an error (HTTP ${res.status}). Try again later.`);
}
