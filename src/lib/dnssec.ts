// Parses and rates DNSSEC public keys (DNSKEY records). Pure functions, no I/O.
//
// Algorithm status comes from the IANA "DNS Security Algorithm Numbers"
// registry (checked 2026-11-30): algorithms marked "MUST NOT" for signing are
// rated High. RSA below 2048 bits is High because NIST no longer approves it
// for signature generation (CAVP validation notes, SP 800-131A).
// ECDSA P-256 (13), Ed25519 (15) and Ed448 (16) are High: the U.S. government
// named these curves for accelerated replacement (see ./usg.ts).

import type { Finding, Severity } from "./assess";
import { USG_DETAIL, USG_SUMMARY } from "./usg";

type Kind = "rsa" | "dsa" | "ecdsa" | "eddsa" | "gost" | "sm2" | "pq";

export const ALGORITHMS: Record<number, { name: string; kind: Kind; mustNotSign?: boolean; usg?: true }> = {
  1: { name: "RSA/MD5", kind: "rsa", mustNotSign: true },
  3: { name: "DSA/SHA-1", kind: "dsa", mustNotSign: true },
  5: { name: "RSA/SHA-1", kind: "rsa", mustNotSign: true },
  6: { name: "DSA-NSEC3-SHA1", kind: "dsa", mustNotSign: true },
  7: { name: "RSASHA1-NSEC3-SHA1", kind: "rsa", mustNotSign: true },
  8: { name: "RSA/SHA-256", kind: "rsa" },
  10: { name: "RSA/SHA-512", kind: "rsa" },
  12: { name: "GOST R 34.10-2001", kind: "gost", mustNotSign: true },
  13: { name: "ECDSA P-256/SHA-256", kind: "ecdsa", usg: true },
  14: { name: "ECDSA P-384/SHA-384", kind: "ecdsa" },
  15: { name: "Ed25519", kind: "eddsa", usg: true },
  16: { name: "Ed448", kind: "eddsa", usg: true },
  17: { name: "SM2/SM3", kind: "sm2" },
  18: { name: "ML-DSA-44", kind: "pq" },
  23: { name: "GOST R 34.10-2012", kind: "gost" },
};

export const algorithmLabel = (n: number) => `${ALGORITHMS[n]?.name ?? "Unknown"} (algorithm ${n})`;

export interface Dnskey {
  algorithm: number;
  /** "KSK" (flags 257, signs the key set) or "ZSK" (flags 256, signs the records). */
  role: "KSK" | "ZSK";
  /** RSA modulus size; null for other algorithms. */
  bits: number | null;
  keyTag: number;
}

/** Parses DNSKEY presentation data: "<flags> <protocol> <algorithm> <base64 key>". */
export function parseDnskey(data: string): Dnskey {
  const [flagsText, protocolText, algText, ...keyParts] = data.trim().split(/\s+/);
  const flags = Number(flagsText);
  const protocol = Number(protocolText);
  const algorithm = Number(algText);
  if (!Number.isInteger(flags) || !Number.isInteger(algorithm) || keyParts.length === 0) throw new Error("Not a DNSKEY record");
  const key = Uint8Array.from(atob(keyParts.join("")), (c) => c.charCodeAt(0));

  let bits: number | null = null;
  if (ALGORITHMS[algorithm]?.kind === "rsa") {
    // RFC 3110: exponent length (1 byte, or 0 then 2 bytes), exponent, modulus.
    let offset = 1;
    let expLen = key[0];
    if (expLen === 0) {
      expLen = (key[1] << 8) | key[2];
      offset = 3;
    }
    let i = offset + expLen;
    while (i < key.length && key[i] === 0) i++;
    bits = i < key.length ? (key.length - i - 1) * 8 + (32 - Math.clz32(key[i])) : 0;
  }

  // Key tag, RFC 4034 Appendix B, over the DNSKEY RDATA in wire format.
  const rdata = [flags >> 8, flags & 255, protocol, algorithm, ...key];
  let acc = 0;
  rdata.forEach((b, i) => (acc += i & 1 ? b : b << 8));
  acc += (acc >> 16) & 0xffff;

  return { algorithm, role: (flags & 1) === 1 ? "KSK" : "ZSK", bits, keyTag: acc & 0xffff };
}

export function assessDnskey(k: Dnskey): { severity: Severity; summary: string } {
  const alg = ALGORITHMS[k.algorithm];
  if (!alg) return { severity: "info", summary: "We do not recognize this algorithm, so we could not assess it." };
  if (alg.mustNotSign) return { severity: "high", summary: "Deprecated: IANA says this algorithm must not be used for signing." };
  if (alg.kind === "rsa" && (k.bits ?? 0) < 2048)
    return { severity: "high", summary: "RSA below 2048 bits is deprecated: NIST no longer approves it for new signatures." };
  if (alg.usg) return { severity: "high", summary: USG_SUMMARY };
  if (alg.kind === "pq") return { severity: "info", summary: "Post-quantum, but experimental: IANA lists it from an informational draft." };
  return { severity: "moderate", summary: "Not broken today. A large future quantum computer could forge signatures made with this key." };
}

export const keyLabel = (k: Dnskey) => {
  const name = ALGORITHMS[k.algorithm]?.name ?? `Unknown algorithm ${k.algorithm}`;
  return k.bits ? `${name}, ${k.bits}-bit` : name;
};

export interface DomainReport {
  overall: Severity;
  findings: Finding[];
  recommendations: string[];
}

export interface DomainFacts {
  zone: string;
  keys: Dnskey[];
  /** Google Public DNS marked the answer as DNSSEC-validated (AD flag). */
  validated: boolean;
  /** The resolver's message when validation failed (SERVFAIL). */
  validationError?: string;
  /** Algorithm numbers used by the root zone and the zone's TLD. */
  chain: { root: number[]; tld: number[]; tldName: string } | null;
}

const ORDER: Severity[] = ["high", "moderate", "info", "none"];
const worst = (a: Severity, b: Severity) => (ORDER.indexOf(a) <= ORDER.indexOf(b) ? a : b);
const list = (algs: number[]) => algs.map((a) => ALGORITHMS[a]?.name ?? `algorithm ${a}`).join(" and ");

export function buildDomainReport(f: DomainFacts): DomainReport {
  const findings: Finding[] = [];
  const recommendations: string[] = [];
  const count = (pred: (k: Dnskey) => boolean) => f.keys.filter(pred).length;

  if (f.validationError) {
    findings.push({
      severity: "info",
      title: "Google Public DNS could not validate this domain",
      detail: `The resolver reported: "${f.validationError}". Validating resolvers may refuse to answer for this domain, so some people cannot reach it. This is a configuration problem, not a cryptographic weakness.`,
      count: 0,
    });
    recommendations.push("Ask your DNS provider to fix the DNSSEC setup. DNSViz (dnsviz.net) shows what is wrong.");
  }

  if (f.keys.length === 0) {
    if (!f.validationError) {
      findings.push({
        severity: "info",
        title: "DNSSEC is not enabled",
        detail:
          "This domain's DNS answers are not signed with DNSSEC, so there are no DNSSEC keys to assess. That is not a quantum issue, but unsigned answers can be forged today by attackers who can intercept DNS traffic.",
        count: 0,
      });
      recommendations.push(
        "Consider enabling DNSSEC with your DNS provider. Choose RSA/SHA-256 (algorithm 8) with keys of at least 2048 bits, or ECDSA P-384 (algorithm 14): neither is on the U.S. government's accelerated list, though neither is post-quantum.",
      );
    }
    return { overall: "info", findings, recommendations };
  }

  if (!f.validated && !f.validationError) {
    findings.push({
      severity: "info",
      title: "DNSSEC keys are published but not in effect",
      detail:
        "This zone publishes DNSSEC keys, but Google Public DNS did not mark its answers as validated. The parent zone may not link to these keys yet (no DS record), so resolvers do not use them.",
      count: 0,
    });
  }

  const deprecated = count((k) => !!ALGORITHMS[k.algorithm]?.mustNotSign);
  const shortRsa = count((k) => ALGORITHMS[k.algorithm]?.kind === "rsa" && !ALGORITHMS[k.algorithm]?.mustNotSign && (k.bits ?? 0) < 2048);
  const classical = count((k) => !!ALGORITHMS[k.algorithm] && ALGORITHMS[k.algorithm].kind !== "pq");
  const usg = count((k) => !!ALGORITHMS[k.algorithm]?.usg);
  const pq = count((k) => ALGORITHMS[k.algorithm]?.kind === "pq");
  const unknown = count((k) => !ALGORITHMS[k.algorithm]);

  if (deprecated > 0) {
    findings.push({
      severity: "high",
      title: "Deprecated DNSSEC algorithms",
      detail: "IANA says these algorithms must not be used for signing. Validators may stop trusting them.",
      count: deprecated,
    });
  }
  if (shortRsa > 0) {
    findings.push({
      severity: "high",
      title: "RSA keys below 2048 bits",
      detail:
        "NIST no longer approves RSA keys below 2048 bits for new signatures. Short zone-signing keys are often replaced every few months to limit the risk, but they still have the smallest safety margin.",
      count: shortRsa,
    });
  }
  if (usg > 0) {
    findings.push({
      severity: "high",
      title: "DNSSEC keys the U.S. government says to replace quickly",
      detail: `These keys use ECDSA P-256 (algorithm 13), Ed25519 (algorithm 15) or Ed448 (algorithm 16). ${USG_DETAIL}`,
      count: usg,
      usg: true,
    });
  }
  if (deprecated + shortRsa + usg > 0) {
    recommendations.push(
      "Ask your DNS provider to move to RSA/SHA-256 (algorithm 8) with keys of at least 2048 bits, or to ECDSA P-384 (algorithm 14). Neither is post-quantum, but neither is on the U.S. government's accelerated list. An algorithm rollover takes planning, so start early.",
    );
  }

  if (classical > 0) {
    findings.push({
      severity: "moderate",
      title: "Signatures a future quantum computer could forge",
      detail:
        "RSA, ECDSA and EdDSA all rely on math that Shor's algorithm solves on a large quantum computer. Such a computer could forge DNS answers for this domain. Unlike encrypted traffic, signatures cannot be broken in hindsight: the risk starts only once such a computer exists.",
      count: classical,
    });
  }

  if (pq > 0) {
    findings.push({
      severity: "info",
      title: "Post-quantum DNSSEC key found",
      detail:
        "This zone publishes an ML-DSA-44 key (algorithm 18). IANA lists it from an informational draft, and most validating resolvers do not support it yet.",
      count: pq,
    });
  }

  if (unknown > 0) {
    findings.push({ severity: "info", title: "Unrecognized algorithms", detail: "We could not assess these keys.", count: unknown });
  }

  const chain = f.chain
    ? ` This zone's DNSSEC also depends on its parent zones: the root zone uses ${list(f.chain.root)}, and .${f.chain.tldName} uses ${list(f.chain.tld)}.`
    : "";
  findings.push({
    severity: "info",
    title: "No standard post-quantum DNSSEC algorithm yet",
    detail: `As of November 2026, the only post-quantum algorithm in IANA's DNSSEC registry is ML-DSA-44 (algorithm 18), and it is experimental.${chain}`,
    count: 0,
  });

  recommendations.push(
    "Use a DNS provider that supports algorithm rollovers, so the zone can move to a post-quantum algorithm once one is standardized.",
    "Follow expert sources such as the Cryptography Incident Review Group (cirg.org) for verified news on cryptanalysis.",
  );

  const overall = findings.reduce<Severity>((acc, x) => worst(acc, x.severity), "info");
  return { overall, findings, recommendations };
}
