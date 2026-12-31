// Checks which TLS key exchange the visitor's browser negotiates, using
// Cloudflare's public research endpoint. Its /cdn-cgi/trace response reports
// the key exchange group ("kex") of the connection it was served over.

import type { Severity } from "./assess";
import { isUsgCurve } from "./usg";

export const TRACE_URL = "https://pq.cloudflareresearch.com/cdn-cgi/trace";

export interface BrowserResult {
  severity: Severity;
  title: string;
  detail: string;
  kex: string;
  tls: string;
  http: string;
}

/** Parses the "key=value" lines of a /cdn-cgi/trace response. */
export function parseTrace(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const i = line.indexOf("=");
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

export function assessTrace(trace: Record<string, string>): BrowserResult {
  const kex = trace.kex ?? "";
  const base = { kex: kex || "unknown", tls: trace.tls ?? "unknown", http: trace.http ?? "unknown" };

  if (/mlkem/i.test(kex)) {
    return {
      ...base,
      severity: "none",
      title: "Your browser uses post-quantum key exchange",
      detail: `This connection used ${kex}, which combines a classic method with ML-KEM, a post-quantum standard. Traffic recorded today from connections like this should stay private even if a large quantum computer is built later.`,
    };
  }
  if (/kyber/i.test(kex)) {
    return {
      ...base,
      severity: "info",
      title: "Your browser uses an early post-quantum draft",
      detail: `This connection used ${kex}, an early draft that came before the final ML-KEM standard. It still adds quantum protection, but browsers have moved to the standard version. Update your browser.`,
    };
  }
  // X25519 and P-256 are on the U.S. government's accelerated list (./usg.ts).
  const usg = isUsgCurve(kex);
  return {
    ...base,
    severity: usg ? "high" : "moderate",
    title: "Your browser does not use post-quantum key exchange",
    detail: `This connection used ${kex || "an unknown method"}, which a large future quantum computer could break. Someone who records your encrypted traffic today could decrypt it later ("harvest now, decrypt later"). Nothing is broken today.${
      usg
        ? ` ${kex} is also on the U.S. government's accelerated list: on December 30, 2026, it said elliptic curves other than P-384 and P-521 should move to post-quantum cryptography quickly. Update your browser, or check whether a VPN, proxy or antivirus is replacing its connections.`
        : ""
    }`,
  };
}

export async function checkBrowser(): Promise<BrowserResult> {
  const res = await fetch(TRACE_URL, { cache: "no-store" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return assessTrace(parseTrace(await res.text()));
}
