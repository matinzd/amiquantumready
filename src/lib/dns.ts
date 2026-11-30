// Looks up a domain's DNSSEC keys through Google Public DNS (DNS-over-HTTPS,
// JSON API). Runs in the visitor's browser; Google sees the domain name.

import { parseDnskey, type DomainFacts } from "./dnssec";
import { ScanError } from "./scan";

const DOH = "https://dns.google/resolve";
const TYPE = { SOA: 6, DS: 43, DNSKEY: 48 } as const;

interface DohRecord {
  name: string;
  type: number;
  data: string;
}

interface DohResponse {
  Status: number;
  AD?: boolean;
  Answer?: DohRecord[];
  Comment?: string;
  extended_dns_errors?: { info_code: number; extra_text?: string }[];
}

/** Turns user input (a domain, URL or IDN) into a lowercase ASCII domain, or null. */
export function normalizeDomain(input: string): string | null {
  let host: string;
  try {
    const text = input.trim();
    host = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(text) ? text : `http://${text}`).hostname;
  } catch {
    return null;
  }
  host = host.toLowerCase().replace(/\.$/, "");
  if (host.length === 0 || host.length > 253) return null;
  const labels = host.split(".");
  if (labels.some((l) => !/^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(l))) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return null; // IPv4 address
  return host;
}

const trimDot = (n: string) => n.replace(/\.$/, "").toLowerCase();

async function doh(name: string, type: keyof typeof TYPE, checkingDisabled = false): Promise<DohResponse> {
  const url = `${DOH}?name=${encodeURIComponent(name)}&type=${type}${checkingDisabled ? "&cd=1" : ""}`;
  let res: Response;
  try {
    res = await fetch(url, { headers: { Accept: "application/dns-json" } });
  } catch {
    throw new ScanError("network", "Could not reach Google Public DNS. Check your connection and try again.");
  }
  if (res.status === 429) throw new ScanError("rate-limit", "Google Public DNS is limiting requests. Wait a minute and try again.");
  if (!res.ok) throw new ScanError("api", `Google Public DNS returned an error (HTTP ${res.status}). Try again later.`);
  return res.json() as Promise<DohResponse>;
}

const recordsOf = (r: DohResponse, name: string, type: keyof typeof TYPE) =>
  (r.Answer ?? []).filter((a) => a.type === TYPE[type] && trimDot(a.name) === name);

const failureText = (r: DohResponse) =>
  r.extended_dns_errors?.map((e) => e.extra_text).find(Boolean) ?? r.Comment ?? "DNSSEC validation failed";

async function algorithmsOf(zone: string): Promise<number[]> {
  const r = await doh(zone, "DNSKEY");
  return [...new Set(recordsOf(r, zone === "." ? "" : zone, "DNSKEY").map((k) => parseDnskey(k.data).algorithm))].sort((a, b) => a - b);
}

/**
 * Finds the DNS zone that holds `domain` and reads its DNSSEC keys. Walks up
 * one label at a time until it finds a name with its own DNSKEY records, or a
 * zone apex (its own SOA record) without them. Only records owned by that exact
 * name are used, so a CNAME never brings in another zone's keys.
 */
export async function lookupDomain(domain: string): Promise<DomainFacts & { query: string }> {
  let name = domain;
  for (;;) {
    let r = await doh(name, "DNSKEY");
    if (r.Status === 3) {
      if (name === domain) throw new ScanError("not-found", "This domain does not exist in DNS.");
    }
    let validationError: string | undefined;
    if (r.Status === 2) {
      validationError = failureText(r);
      r = await doh(name, "DNSKEY", true);
    }
    const keys = recordsOf(r, name, "DNSKEY").map((k) => parseDnskey(k.data));
    const isApex = keys.length > 0 || validationError || recordsOf(await doh(name, "SOA"), name, "SOA").length > 0;
    if (isApex) {
      const labels = name.split(".");
      const tldName = labels[labels.length - 1];
      const chain = keys.length > 0 && labels.length > 1 ? { root: await algorithmsOf("."), tld: await algorithmsOf(tldName), tldName } : null;
      return { query: domain, zone: name, keys, validated: r.AD === true && !validationError, validationError, chain };
    }
    const dot = name.indexOf(".");
    if (dot < 0) throw new ScanError("not-found", "Could not find the DNS zone for this domain.");
    name = name.slice(dot + 1);
  }
}
