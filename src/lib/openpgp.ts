// Parses OpenPGP public keys (ASCII-armored) and rates their algorithms.
// Only public key and public subkey packets are read; everything else is skipped.
//
// Sources: RFC 9580 (OpenPGP) for algorithm IDs and deprecations, RFC 9980
// (post-quantum OpenPGP, IDs 30-36), IANA OpenPGP registry (checked
// 2026-11-30). ID 8 is not assigned by IANA; GnuPG 2.5 uses it in v5 keys for
// its LibrePGP ML-KEM ("Kyber") composite.
// Elliptic curve keys other than NIST P-384 and P-521 are High: the U.S.
// government named them for accelerated replacement (see ./usg.ts).
// Post-quantum composites are rated by their post-quantum part.

import type { Finding, Severity } from "./assess";
import { USG_DETAIL, USG_SUMMARY, isUsgCurve } from "./usg";

type Use = "encrypt" | "sign" | "both";
type Kind = "rsa" | "dsa" | "elgamal" | "ecc" | "pq";

export const PGP_ALGORITHMS: Record<number, { name: string; kind: Kind; use: Use; deprecated?: string }> = {
  1: { name: "RSA", kind: "rsa", use: "both" },
  2: { name: "RSA (encrypt-only)", kind: "rsa", use: "encrypt", deprecated: "RFC 9580 deprecates the encrypt-only RSA type." },
  3: { name: "RSA (sign-only)", kind: "rsa", use: "sign", deprecated: "RFC 9580 deprecates the sign-only RSA type." },
  8: { name: "ML-KEM (Kyber) composite, LibrePGP", kind: "pq", use: "encrypt" },
  16: { name: "Elgamal", kind: "elgamal", use: "encrypt", deprecated: "RFC 9580 says implementations must not encrypt to Elgamal keys." },
  17: { name: "DSA", kind: "dsa", use: "sign", deprecated: "RFC 9580 says implementations must not sign or verify with DSA keys." },
  18: { name: "ECDH", kind: "ecc", use: "encrypt" },
  19: { name: "ECDSA", kind: "ecc", use: "sign" },
  20: { name: "Elgamal (encrypt or sign)", kind: "elgamal", use: "both", deprecated: "RFC 9580 no longer permits Elgamal signing keys." },
  22: { name: "EdDSA (legacy format)", kind: "ecc", use: "sign" },
  25: { name: "X25519", kind: "ecc", use: "encrypt" },
  26: { name: "X448", kind: "ecc", use: "encrypt" },
  27: { name: "Ed25519", kind: "ecc", use: "sign" },
  28: { name: "Ed448", kind: "ecc", use: "sign" },
  30: { name: "ML-DSA-65+Ed25519", kind: "pq", use: "sign" },
  31: { name: "ML-DSA-87+Ed448", kind: "pq", use: "sign" },
  32: { name: "SLH-DSA-SHAKE-128s", kind: "pq", use: "sign" },
  33: { name: "SLH-DSA-SHAKE-128f", kind: "pq", use: "sign" },
  34: { name: "SLH-DSA-SHAKE-256s", kind: "pq", use: "sign" },
  35: { name: "ML-KEM-768+X25519", kind: "pq", use: "encrypt" },
  36: { name: "ML-KEM-1024+X448", kind: "pq", use: "encrypt" },
};

// Curve OIDs (hex) from the IANA "OpenPGP ECC Curve OIDs" registry.
const CURVES: Record<string, string> = {
  "2a8648ce3d030107": "NIST P-256",
  "2b81040022": "NIST P-384",
  "2b81040023": "NIST P-521",
  "2b2403030208010107": "brainpoolP256r1",
  "2b240303020801010b": "brainpoolP384r1",
  "2b240303020801010d": "brainpoolP512r1",
  "2b06010401da470f01": "Ed25519",
  "2b060104019755010501": "Curve25519",
  // RFC 8410 OIDs, used by GnuPG's LibrePGP ML-KEM composite (seen in GnuPG 2.5.22 keys).
  "2b656e": "Curve25519",
  "2b656f": "Curve448",
};

export interface PgpKey {
  primary: boolean;
  version: number;
  algorithm: number;
  /** RSA, DSA or Elgamal size; null for curve-based and post-quantum keys. */
  bits: number | null;
  curve: string | null;
  /** 16 hex digits, uppercase, as GnuPG shows it. */
  keyId: string;
}

/** Decodes ASCII armor into the binary packet stream. */
export function dearmor(armored: string): Uint8Array {
  const lines = armored.replace(/\r/g, "").split("\n");
  const start = lines.findIndex((l) => l.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
  if (start < 0) throw new Error("Not an armored OpenPGP public key");
  let i = start + 1;
  while (i < lines.length && lines[i].trim() !== "") i++; // armor headers end at a blank line
  const body: string[] = [];
  for (i++; i < lines.length; i++) {
    const l = lines[i].trim();
    if (l.startsWith("-----END") || l.startsWith("=")) break; // "=" starts the checksum line
    body.push(l);
  }
  return Uint8Array.from(atob(body.join("")), (c) => c.charCodeAt(0));
}

/** Splits a packet stream into [tag, body] pairs (RFC 9580 section 4.2). */
function* packets(data: Uint8Array): Generator<[number, Uint8Array]> {
  let p = 0;
  while (p < data.length) {
    const h = data[p++];
    if (!(h & 0x80)) throw new Error("Bad packet header");
    let tag: number;
    let len: number;
    if (h & 0x40) {
      tag = h & 0x3f;
      const b = data[p++];
      if (b < 192) len = b;
      else if (b < 224) len = ((b - 192) << 8) + data[p++] + 192;
      else if (b === 255) {
        len = ((data[p] << 24) | (data[p + 1] << 16) | (data[p + 2] << 8) | data[p + 3]) >>> 0;
        p += 4;
      } else throw new Error("Partial body lengths are not used in key packets");
    } else {
      tag = (h >> 2) & 0x0f;
      const t = h & 3;
      if (t === 3) throw new Error("Indeterminate length");
      const n = [1, 2, 4][t];
      len = 0;
      for (let k = 0; k < n; k++) len = len * 256 + data[p++];
    }
    if (p + len > data.length) throw new Error("Truncated packet");
    yield [tag, data.subarray(p, p + len)];
    p += len;
  }
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const mpiBits = (b: Uint8Array, at: number) => (b[at] << 8) | b[at + 1];

async function keyId(version: number, body: Uint8Array): Promise<string> {
  if (version === 4) {
    const pre = new Uint8Array([0x99, body.length >> 8, body.length & 255]);
    const d = new Uint8Array(await crypto.subtle.digest("SHA-1", new Uint8Array([...pre, ...body])));
    return hex(d.subarray(12)).toUpperCase();
  }
  // v5 (LibrePGP) and v6 (RFC 9580): SHA-256 over 0x9A/0x9B, 4-octet length, body.
  const n = body.length;
  const pre = new Uint8Array([version === 5 ? 0x9a : 0x9b, n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255]);
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array([...pre, ...body])));
  return hex(d.subarray(0, 8)).toUpperCase();
}

async function parseKeyPacket(body: Uint8Array, primary: boolean): Promise<PgpKey> {
  const version = body[0];
  if (version !== 4 && version !== 5 && version !== 6) throw new Error(`Unsupported key version ${version}`);
  const algorithm = body[5];
  const at = version === 4 ? 6 : 10; // v5/v6 add a 4-octet key material length
  const kind = PGP_ALGORITHMS[algorithm]?.kind;
  let bits: number | null = null;
  let curve: string | null = null;
  if (kind === "rsa" || kind === "dsa" || kind === "elgamal") bits = mpiBits(body, at);
  else if ([18, 19, 22, 8].includes(algorithm)) {
    const oidLen = body[at];
    curve = CURVES[hex(body.subarray(at + 1, at + 1 + oidLen))] ?? "unknown curve";
  } else if (algorithm === 25 || algorithm === 30 || algorithm === 35) curve = "Curve25519";
  else if (algorithm === 26 || algorithm === 31 || algorithm === 36) curve = "Curve448";
  return { primary, version, algorithm, bits, curve, keyId: await keyId(version, body) };
}

/** Returns the primary key and subkeys of every certificate in the armored text. */
export async function parsePgpKeys(armored: string): Promise<PgpKey[]> {
  const out: PgpKey[] = [];
  for (const [tag, body] of packets(dearmor(armored))) {
    if (tag === 6 || tag === 14) out.push(await parseKeyPacket(body, tag === 6));
  }
  if (out.length === 0) throw new Error("No public key packets found");
  return out;
}

export function pgpKeyLabel(k: PgpKey): string {
  const a = PGP_ALGORITHMS[k.algorithm];
  if (!a) return `Unknown algorithm ${k.algorithm}`;
  if (k.bits) return `${a.name} ${k.bits}-bit`;
  return k.curve && a.kind !== "pq" ? `${a.name} ${k.curve}` : k.curve ? `${a.name} (${k.curve})` : a.name;
}

/** A classic elliptic curve key on a curve the U.S. government named for accelerated replacement (./usg.ts). */
export function isUsgPgpKey(k: PgpKey): boolean {
  if (PGP_ALGORITHMS[k.algorithm]?.kind !== "ecc") return false;
  // X25519 (25), X448 (26), Ed25519 (27) and Ed448 (28): the algorithm is the curve.
  return [25, 26, 27, 28].includes(k.algorithm) || isUsgCurve(k.curve);
}

export function assessPgpKey(k: PgpKey): { severity: Severity; summary: string } {
  const a = PGP_ALGORITHMS[k.algorithm];
  if (!a) return { severity: "info", summary: "We do not recognize this algorithm, so we could not assess it." };
  if (a.deprecated) return { severity: "high", summary: `Deprecated. ${a.deprecated}` };
  if (a.kind === "rsa" && (k.bits ?? 0) < 2048)
    return { severity: "high", summary: "RFC 9580 says implementations must not use RSA keys below 2048 bits." };
  if (isUsgPgpKey(k)) return { severity: "high", summary: USG_SUMMARY };
  if (a.kind === "pq") {
    return k.algorithm === 8
      ? { severity: "none", summary: "Post-quantum encryption in GnuPG's LibrePGP format. Other OpenPGP tools use the RFC 9980 format." }
      : { severity: "none", summary: "Post-quantum algorithm from RFC 9980." };
  }
  if (a.kind === "rsa" && (k.bits ?? 0) < 3072)
    return { severity: "moderate", summary: "Quantum-vulnerable. RFC 9580 also says RSA keys below 3072 bits should not be used." };
  if (a.use === "encrypt")
    return { severity: "moderate", summary: "Messages encrypted to this key today could be decrypted later by a large quantum computer." };
  if (a.use === "sign")
    return { severity: "moderate", summary: "Not broken today. A large future quantum computer could forge signatures made with this key." };
  return { severity: "moderate", summary: "Not broken today. A large future quantum computer could decrypt messages sent to this key and forge its signatures." };
}

export interface PgpReport {
  overall: Severity;
  findings: Finding[];
  recommendations: string[];
}

const ORDER: Severity[] = ["high", "moderate", "info", "none"];
const worst = (a: Severity, b: Severity) => (ORDER.indexOf(a) <= ORDER.indexOf(b) ? a : b);

/**
 * Rates active keys (primary keys and subkeys together). `inactive` counts keys
 * the host marks as expired or revoked; they are reported but not rated.
 */
export function buildPgpReport(keys: PgpKey[], { inactive = 0, unreadable = 0 } = {}): PgpReport {
  const findings: Finding[] = [];
  const recommendations: string[] = [];
  const rated = keys.map((k) => ({ k, a: PGP_ALGORITHMS[k.algorithm], ...assessPgpKey(k) }));
  const count = (pred: (r: (typeof rated)[number]) => boolean) => rated.filter(pred).length;

  if (unreadable > 0) {
    findings.push({ severity: "info", title: "PGP keys that could not be read", detail: "We could not parse these keys, so they are not rated.", count: unreadable });
  }
  if (inactive > 0) {
    findings.push({
      severity: "info",
      title: "Expired or revoked PGP keys",
      detail: "These keys can no longer be used, so they are not rated. Delete them to keep your key list clean.",
      count: inactive,
    });
  }
  if (keys.length === 0) {
    return { overall: findings.length ? "info" : "none", findings, recommendations };
  }

  const usg = count((r) => isUsgPgpKey(r.k));
  const high = count((r) => r.severity === "high" && !isUsgPgpKey(r.k));
  const encrypt = count((r) => r.a?.kind !== "pq" && !!r.a && r.a.use !== "sign");
  const sign = count((r) => r.a?.kind !== "pq" && !!r.a && r.a.use === "sign");
  const midRsa = count((r) => r.a?.kind === "rsa" && !r.a.deprecated && (r.k.bits ?? 0) >= 2048 && (r.k.bits ?? 0) < 3072);
  const pq = count((r) => r.a?.kind === "pq");
  const unknown = count((r) => !r.a);

  if (high > 0) {
    findings.push({
      severity: "high",
      title: "Deprecated PGP keys",
      detail: "RFC 9580, the current OpenPGP standard, says implementations must not use DSA, must not encrypt to Elgamal, and must not use RSA keys below 2048 bits.",
      count: high,
    });
    recommendations.push(
      "Replace the deprecated PGP keys. Use post-quantum keys from RFC 9980 when your OpenPGP software supports them, or else RSA of at least 3072 bits.",
    );
  }
  if (usg > 0) {
    findings.push({
      severity: "high",
      title: "PGP keys the U.S. government says to replace quickly",
      detail: `These keys use Ed25519, X25519, Ed448, X448, NIST P-256 or a Brainpool curve. ${USG_DETAIL}`,
      count: usg,
      usg: true,
    });
    recommendations.push(
      "Plan to replace these keys. When your OpenPGP software supports RFC 9980, move to ML-DSA-65+Ed25519 for signing and ML-KEM-768+X25519 for encryption: the post-quantum part protects them. Until then, RSA of at least 3072 bits and NIST P-384 or P-521 are not on the accelerated list, but are not post-quantum.",
    );
  }
  if (encrypt + sign > 0) {
    findings.push({
      severity: "moderate",
      title: "PGP keys a future quantum computer could break",
      detail: `Encryption keys matter most: messages encrypted to them today could be recorded and decrypted later ("harvest now, decrypt later"). Signing keys could be forged only once such a computer exists. Found: ${encrypt} encryption-capable and ${sign} signing-only key${sign === 1 ? "" : "s"}.`,
      count: encrypt + sign,
    });
  }
  if (midRsa > 0) {
    findings.push({
      severity: "moderate",
      title: "RSA PGP keys below 3072 bits",
      detail: "RFC 9580 says implementations should not use RSA keys below 3072 bits.",
      count: midRsa,
    });
  }
  if (pq > 0) {
    findings.push({
      severity: "none",
      title: "Post-quantum PGP keys",
      detail: "These keys use post-quantum algorithms. Messages encrypted to a post-quantum key stay protected even if a large quantum computer is built later.",
      count: pq,
    });
  }
  if (unknown > 0) {
    findings.push({ severity: "info", title: "Unrecognized PGP algorithms", detail: "We could not assess these keys.", count: unknown });
  }
  if (encrypt > 0) {
    recommendations.push(
      "Post-quantum OpenPGP is standardized in RFC 9980. When your OpenPGP software supports it, add a post-quantum encryption subkey (ML-KEM-768+X25519) so new messages to you are protected against later decryption.",
    );
  }

  const overall = findings.reduce<Severity>((acc, x) => worst(acc, x.severity), "none");
  return { overall, findings, recommendations };
}
