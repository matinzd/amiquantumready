// Server only. Decides which addresses the server-side checks may connect to,
// so the function cannot be used to reach private networks (SSRF).

import { BlockList, isIP } from "node:net";
import { Resolver } from "node:dns/promises";
import { NetError, normalizeHost } from "./host";

// IANA IPv4 Special-Purpose Address Registry (every entry, checked 2026-12-04),
// plus multicast. Some entries are globally reachable (AS112, AMT, anycast), but
// nobody needs to check them, so blocking all is simpler.
const V4_BLOCKED: [string, number][] = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10], // CGNAT, also Alibaba Cloud metadata 100.100.100.200
  ["127.0.0.0", 8],
  ["169.254.0.0", 16], // Link-local, also cloud metadata 169.254.169.254
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.31.196.0", 24],
  ["192.52.193.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["192.175.48.0", 24],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4], // Multicast
  ["240.0.0.0", 4], // Reserved, includes 255.255.255.255
];

// IPv6 is deny-by-default: only global unicast (2000::/3) is allowed. That
// blocks loopback, unspecified, IPv4-mapped (::ffff:0:0/96), IPv4-compatible,
// NAT64 (64:ff9b::/96), unique-local (fc00::/7, also AWS metadata fd00:ec2::254),
// link-local, multicast and SRv6 without listing them.
const V6_ALLOWED: [string, number][] = [["2000::", 3]];

// Entries of the IANA IPv6 Special-Purpose Address Registry inside 2000::/3
// (checked 2026-12-04).
// 6to4 and Teredo embed IPv4 addresses, so they are blocked whole.
const V6_BLOCKED: [string, number][] = [
  ["2001::", 23], // IETF protocol assignments: Teredo, benchmarking, ORCHID, and more
  ["2001:db8::", 32], // Documentation
  ["2002::", 16], // 6to4
  ["2620:4f:8000::", 48], // AS112
  ["3fff::", 20], // Documentation
];

function blockList(ranges: [string, number][], type: "ipv4" | "ipv6"): BlockList {
  const list = new BlockList();
  for (const [net, prefix] of ranges) list.addSubnet(net, prefix, type);
  return list;
}

const v4Blocked = blockList(V4_BLOCKED, "ipv4");
const v6Allowed = blockList(V6_ALLOWED, "ipv6");
const v6Blocked = blockList(V6_BLOCKED, "ipv6");

/** True when `ip` is a public unicast address that the checks may connect to. */
export function isPublicAddress(ip: string): boolean {
  switch (isIP(ip)) {
    case 4:
      return !v4Blocked.check(ip, "ipv4");
    case 6:
      return v6Allowed.check(ip, "ipv6") && !v6Blocked.check(ip, "ipv6");
    default:
      return false;
  }
}

/** A host that passed the guard. Connect to `address`, never to `host` again. */
export interface Target {
  /** Normalized hostname or IP literal, for TLS SNI and for the report. */
  host: string;
  /** The vetted address to connect to. IPv4 when the host has one. */
  address: string;
  family: 4 | 6;
}

/** Returns the A and AAAA addresses of `host`. Both lists can be empty. */
export type Resolve = (host: string) => Promise<{ v4: string[]; v6: string[] }>;

const NO_RECORDS = new Set(["ENOTFOUND", "ENODATA"]);

/**
 * Asks DNS directly (A and AAAA, through the system's DNS servers). It does
 * not read /etc/hosts. The trailing dot stops search domains from being added.
 */
export const resolveDns: Resolve = async (host) => {
  const resolver = new Resolver({ timeout: 3000, tries: 2 });
  const query = async (rrtype: "A" | "AAAA") => {
    try {
      return rrtype === "A" ? await resolver.resolve4(`${host}.`) : await resolver.resolve6(`${host}.`);
    } catch (e) {
      if (NO_RECORDS.has((e as NodeJS.ErrnoException).code ?? "")) return [];
      throw new NetError("network", "The DNS lookup failed. Try again later.", { cause: e });
    }
  };
  const [v4, v6] = await Promise.all([query("A"), query("AAAA")]);
  return { v4, v6 };
};

/**
 * Validates and resolves user input. Rejects the host if any of its addresses
 * is not public, so a name that mixes public and private addresses is refused.
 */
export async function vet(input: string, resolve: Resolve = resolveDns): Promise<Target> {
  const host = normalizeHost(input);
  if (!host) throw new NetError("invalid", "Enter a hostname such as example.com, without https:// or a port.");

  const family = isIP(host);
  const { v4, v6 } = family === 4 ? { v4: [host], v6: [] } : family === 6 ? { v4: [], v6: [host] } : await resolve(host);
  if (v4.length + v6.length === 0) throw new NetError("not-found", "This name has no IPv4 or IPv6 address in DNS.");
  if (![...v4, ...v6].every(isPublicAddress)) {
    throw new NetError("blocked", "This host points to a private or reserved address, so we do not connect to it.");
  }
  return v4.length > 0 ? { host, address: v4[0], family: 4 } : { host, address: v6[0], family: 6 };
}
