// Hostname input and error kinds for the server-side checks (website TLS and
// SSH server). No Node.js imports, so browser scripts can use this file too.

export type NetErrorKind = "invalid" | "not-found" | "blocked" | "timeout" | "refused" | "network" | "internal";

/** An error the UI can show. Messages never contain the hostname, because errors can end up in logs. */
export class NetError extends Error {
  constructor(
    readonly kind: NetErrorKind,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
  }
}

const LABEL = /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/;

/**
 * Turns user input into a lowercase ASCII hostname or a canonical IP address,
 * or returns null. Accepts only a bare name or IP: no scheme, port, path or
 * user info. IPv6 can have brackets. IDNs become punycode. IPv4 shorthand such
 * as `0x7f.1` becomes its dotted form (`127.0.0.1`), so the address check sees
 * the address that a connection would use.
 */
export function normalizeHost(input: string): string | null {
  let text = input.trim().toLowerCase();
  if (/^\[.*:.*\]$/.test(text)) text = text.slice(1, -1);

  if (text.includes(":")) {
    if (!/^[\da-f:.]+$/.test(text)) return null;
    try {
      return new URL(`http://[${text}]/`).hostname.slice(1, -1);
    } catch {
      return null;
    }
  }

  if (!/^[^\s/\\?#@%[\]]+$/u.test(text)) return null;
  let host: string;
  try {
    host = new URL(`http://${text}/`).hostname.replace(/\.$/, "");
  } catch {
    return null;
  }
  if (host.length === 0 || host.length > 253) return null;
  const labels = host.split(".");
  if (labels.some((l) => !LABEL.test(l))) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return /^\d+\.\d+\.\d+\.\d+$/.test(host) ? host : null;
  // A single label (localhost, intranet) is never a public name.
  return labels.length >= 2 ? host : null;
}

export const RATE_LIMITED_MESSAGE = "Too many checks from your network. Wait a minute, then try again.";

const KINDS = new Set<string>(["invalid", "not-found", "blocked", "timeout", "refused", "network", "internal"]);

/** What a check endpoint answered: the result, or an error the page can explain. */
export type CheckResponse<T> =
  | { result: T }
  | { kind: NetErrorKind | "rate-limited" | "unknown"; message: string | null };

/**
 * Reads a response from /api/tls/ or /api/ssh/. A 429 comes from Vercel's
 * firewall rate limit, not from our handler, and other platform errors (for
 * example a gateway timeout page) are not our JSON, so neither may parse.
 */
export async function readCheckResponse<T>(res: Response): Promise<CheckResponse<T>> {
  if (res.status === 429) return { kind: "rate-limited", message: RATE_LIMITED_MESSAGE };
  const body: unknown = await res.json().catch(() => null);
  if (body && typeof body === "object") {
    if (res.ok && "result" in body) return { result: (body as { result: T }).result };
    const error = (body as { error?: { kind?: unknown; message?: unknown } }).error;
    if (error && typeof error.kind === "string" && KINDS.has(error.kind)) {
      return { kind: error.kind as NetErrorKind, message: typeof error.message === "string" ? error.message : null };
    }
  }
  return { kind: "unknown", message: null };
}
