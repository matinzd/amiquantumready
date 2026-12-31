// Rates the facts from one TLS connection to a website. Pure functions, no I/O
// and no Node.js imports, so the browser can build the report from the JSON.
//
// Sources for High ratings:
//   RFC 8996 deprecates TLS 1.0 and 1.1 (Node.js does not connect with them).
//   NIST SP 800-131A: RSA below 2048 bits, SHA-1 signatures and DSA are not
//   approved for new signatures (DSA also: FIPS 186-5). The CA/Browser Forum
//   Baseline Requirements (section 6.1.5) require RSA keys of at least 2048
//   bits in publicly trusted certificates. NIST never approved MD5; RFC 6151
//   says MD5 "is no longer acceptable where collision resistance is required
//   such as digital signatures".
//
// Roots: only the key is rated. RFC 5280 section 6.1.1 (d) makes the trust
// anchor an input to path validation: its name and public key, "trusted
// because it was delivered to the path processing procedure by some
// trustworthy out-of-band procedure". Section 6.1: "When the trust anchor is
// provided in the form of a self-signed certificate, this self-signed
// certificate is not included as part of the prospective certification path."
// So a SHA-1 self-signature on a root is not a weakness.
//
// Elliptic curves other than P-384 and P-521 (P-256, X25519, Ed25519, ...) are
// High, for key exchange and certificate keys: the U.S. government named them
// for accelerated replacement (see ../usg.ts). X25519MLKEM768 is rated by its
// ML-KEM part.

import type { Finding, Severity } from "../assess";
import { USG_DETAIL, USG_SUMMARY, isUsgCurve } from "../usg";

export type CertRole = "server" | "intermediate" | "root";

/** One certificate on the path from the server certificate to the root, as plain JSON. */
export interface CertInfo {
  role: CertRole;
  /** Common name, or the first DNS name for a certificate without one. */
  subject: string;
  issuer: string;
  /** Node.js key type: "rsa", "rsa-pss", "ec", "ed25519", "ml-dsa-65", ... or "unknown". */
  keyType: string;
  /** RSA modulus size; null for other key types. */
  keyBits: number | null;
  /** NIST name (P-256) when known, else the OpenSSL name; null when not an EC key. */
  curve: string | null;
  signatureOid: string;
  /** OpenSSL's name for the signature algorithm, when it knows one. */
  signature: string | null;
  /** ISO 8601. */
  validFrom: string;
  validTo: string;
  /** "sent": the server sent it. "trust-store": our server added it from its trust store. */
  source: "sent" | "trust-store";
  /** It is in our server's trust store (the Mozilla list that Node.js ships with). */
  inTrustStore: boolean;
}

/** The certificate path our server rebuilt from what the server sent and its trust store. */
export interface ChainFacts {
  /** Server certificate first, root last when found. */
  certificates: CertInfo[];
  /** The path ends in a self-signed certificate (a root, or a self-signed server certificate). */
  rootFound: boolean;
  /** Certificates the server sent that are not on the path, such as a cross-signed copy of the root. Not rated. */
  unused: { subject: string; issuer: string }[];
}

export interface TlsFacts extends ChainFacts {
  /** "TLSv1.3" or "TLSv1.2". */
  protocol: string;
  /** IANA cipher suite name, e.g. TLS_AES_256_GCM_SHA384. */
  cipher: string;
  /** Key exchange group, e.g. X25519MLKEM768 or X25519; null when Node.js did not report one. */
  group: string | null;
  /** "TLSGroup", "ECDH" or "DH"; null when unknown. */
  groupType: string | null;
  /** Key size Node.js reports for ECDH and DH (for DH, the only way to tell its strength); null otherwise. */
  groupBits: number | null;
  /** The chain validated against Node.js's built-in root certificates and matches the hostname. */
  authorized: boolean;
  /** Node.js error code when `authorized` is false. */
  authorizationError: string | null;
}

const CURVES: Record<string, string> = { prime256v1: "P-256", secp384r1: "P-384", secp521r1: "P-521" };
export const curveName = (c: string) => CURVES[c] ?? c;

type Hash = "SHA-1" | "MD5";
export const SIGNATURES: Record<string, { label: string; weak?: Hash; pq?: true }> = {
  "1.2.840.113549.1.1.4": { label: "RSA with MD5", weak: "MD5" },
  "1.2.840.113549.1.1.5": { label: "RSA with SHA-1", weak: "SHA-1" },
  "1.2.840.113549.1.1.10": { label: "RSA-PSS" },
  "1.2.840.113549.1.1.11": { label: "RSA with SHA-256" },
  "1.2.840.113549.1.1.12": { label: "RSA with SHA-384" },
  "1.2.840.113549.1.1.13": { label: "RSA with SHA-512" },
  "1.2.840.113549.1.1.14": { label: "RSA with SHA-224" },
  "1.2.840.10040.4.3": { label: "DSA with SHA-1", weak: "SHA-1" },
  "1.2.840.10045.4.1": { label: "ECDSA with SHA-1", weak: "SHA-1" },
  "1.2.840.10045.4.3.2": { label: "ECDSA with SHA-256" },
  "1.2.840.10045.4.3.3": { label: "ECDSA with SHA-384" },
  "1.2.840.10045.4.3.4": { label: "ECDSA with SHA-512" },
  "1.3.101.112": { label: "Ed25519" },
  "1.3.101.113": { label: "Ed448" },
  "2.16.840.1.101.3.4.3.17": { label: "ML-DSA-44", pq: true },
  "2.16.840.1.101.3.4.3.18": { label: "ML-DSA-65", pq: true },
  "2.16.840.1.101.3.4.3.19": { label: "ML-DSA-87", pq: true },
};

export const signatureLabel = (c: CertInfo) => SIGNATURES[c.signatureOid]?.label ?? c.signature ?? c.signatureOid;

const CLASSICAL_KEYS = new Set(["rsa", "rsa-pss", "ec", "ed25519", "ed448", "dsa"]);
const isPqKey = (t: string) => /^(ml|slh)-dsa-/.test(t);
const isRsa = (c: CertInfo) => c.keyType === "rsa" || c.keyType === "rsa-pss";

export function keyLabel(c: CertInfo): string {
  if (isRsa(c)) return `${c.keyType === "rsa" ? "RSA" : "RSA-PSS"} ${c.keyBits}-bit`;
  if (c.keyType === "ec") return `ECDSA ${c.curve ?? ""}`.trim();
  if (c.keyType === "ed25519") return "Ed25519";
  if (c.keyType === "ed448") return "Ed448";
  if (c.keyType === "dsa") return "DSA";
  if (isPqKey(c.keyType)) return c.keyType.toUpperCase();
  return "Unknown key type";
}

const SEVERITY_ORDER: Severity[] = ["high", "moderate", "info", "none"];
const worst = (a: Severity, b: Severity) => (SEVERITY_ORDER.indexOf(a) <= SEVERITY_ORDER.indexOf(b) ? a : b);

/** Days before expiry at which a certificate counts as "expires soon". */
export const EXPIRES_SOON_DAYS = 14;

export type Validity = "valid" | "expires-soon" | "expired" | "not-yet-valid";

export function validity(c: CertInfo, now: Date): Validity {
  const t = now.getTime();
  if (t < Date.parse(c.validFrom)) return "not-yet-valid";
  const left = Date.parse(c.validTo) - t;
  if (left < 0) return "expired";
  return left <= EXPIRES_SOON_DAYS * 86_400_000 ? "expires-soon" : "valid";
}

/**
 * Rates one certificate by its own key and by the signature its issuer made on
 * it. For a root, only the key counts: its self-signature is not used for trust.
 */
/** A certificate key on a curve the U.S. government named for accelerated replacement (../usg.ts). */
export const isUsgCertKey = (c: CertInfo) => c.keyType === "ed25519" || c.keyType === "ed448" || (c.keyType === "ec" && isUsgCurve(c.curve));

/** A classic key exchange on such a curve, such as X25519 or P-256. Hybrids with ML-KEM are not. */
export const isUsgKeyExchange = (f: TlsFacts) => keyExchangeKind(f) === "classical" && isUsgCurve(f.group);

export function assessCert(c: CertInfo): { severity: Severity; summary: string } {
  const root = c.role === "root";
  // A root's self-signature is not checked, so any algorithm counts as known.
  const sig: (typeof SIGNATURES)[string] | undefined = root ? { label: "self-signed" } : SIGNATURES[c.signatureOid];
  if (isRsa(c) && (c.keyBits ?? 0) < 2048)
    return { severity: "high", summary: "RSA below 2048 bits is deprecated: NIST no longer approves it for new signatures." };
  if (sig?.weak === "MD5") return { severity: "high", summary: "Signed with MD5, which RFC 6151 says is not acceptable for digital signatures." };
  if (sig?.weak) return { severity: "high", summary: "Signed with SHA-1, which NIST no longer approves for signatures." };
  if (c.keyType === "dsa") return { severity: "high", summary: "DSA is deprecated: NIST no longer approves it for new signatures." };
  const keyPq = isPqKey(c.keyType);
  if ((!keyPq && !CLASSICAL_KEYS.has(c.keyType)) || !sig)
    return { severity: "info", summary: "We do not recognize this key type or signature algorithm, so we could not assess it." };
  if (isUsgCertKey(c)) return { severity: "high", summary: USG_SUMMARY };
  if (root) {
    if (keyPq) return { severity: "none", summary: "Post-quantum key." };
    return {
      severity: "moderate",
      summary: "Not broken today. A large future quantum computer could work out this root's private key and sign false certificates. That needs the quantum computer at the time of the attack.",
    };
  }
  if (keyPq && sig.pq) return { severity: "none", summary: "Post-quantum key and signature." };
  return { severity: "moderate", summary: "Not broken today. A large future quantum computer could forge this certificate." };
}

export type KeyExchange = "pq" | "classical" | "unknown";

export function keyExchangeKind(f: TlsFacts): KeyExchange {
  if (f.group && /mlkem/i.test(f.group)) return "pq";
  if (f.groupType === "ECDH" || f.groupType === "DH") return "classical";
  // TLS 1.2 RSA key transport: no ephemeral key at all, and no forward secrecy.
  if (!f.group && f.cipher.startsWith("TLS_RSA_")) return "classical";
  return "unknown";
}

/** Readable name for the key exchange, e.g. X25519MLKEM768, X25519, P-256. */
export function keyExchangeLabel(f: TlsFacts): string {
  if (f.group) return curveName(f.group);
  if (f.groupType === "DH") return f.groupBits ? `DHE ${f.groupBits}-bit` : "DHE";
  return f.cipher.startsWith("TLS_RSA_") ? "RSA key transport" : "Unknown";
}

export const protocolLabel = (p: string) => p.replace(/^TLSv/, "TLS ");

const TRUST_REASONS: Record<string, string> = {
  CERT_HAS_EXPIRED: "A certificate in the chain has expired.",
  CERT_NOT_YET_VALID: "A certificate in the chain is not valid yet.",
  DEPTH_ZERO_SELF_SIGNED_CERT: "The certificate is self-signed.",
  SELF_SIGNED_CERT_IN_CHAIN: "The chain ends in a root certificate that is not on the list of trusted roots.",
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: "The chain does not lead to a trusted root certificate. The server may not send its intermediate certificates.",
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: "The chain does not lead to a trusted root certificate. The server may not send its intermediate certificates.",
  ERR_TLS_CERT_ALTNAME_INVALID: "The certificate is not valid for this hostname.",
  // Node.js reports "UNSPECIFIED" for OpenSSL errors it has no name for. The
  // usual cause is OpenSSL's security level, for example an RSA-1024 leaf
  // (test/tls.test.ts checks this).
  UNSPECIFIED:
    "The certificate uses a key or signature that current TLS libraries reject as too weak, for example RSA below 2048 bits.",
};

// Chrome and P-256 CA keys. Source: Chrome Root Program, "Chrome will soon
// block certificate chains that include P-256 CA keys", CCADB public list,
// 2026-12-04 (https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o):
//   "Due to the increasing urgency to move to post-quantum cryptography and,
//   in the meantime, stronger classical algorithms, starting at 00:00:00 UTC
//   on March 15, 2027, Chrome plans to block TLS server authentication
//   certificates that chain to a root in the Chrome Root Store if any CA
//   certificate in the chain has an ECDSA P-256 (secp256r1) key."
//   "This covers roots and subordinate CAs (including cross-certificates)."
//   "Subscriber keys are not affected at this time. A leaf certificate with a
//   P-256 key will continue to work as long as no CA certificate in its chain
//   uses P-256."
//   "Aligned with CNSA 1.0, we recommend P-384, or RSA with a modulus of at
//   least 3072 bits."
// This is a trust deadline, not a quantum rating, so it stays out of
// `findings` and does not change `overall`.

/** When Chrome plans to start blocking chains with a P-256 CA key. */
export const CHROME_P256_DEADLINE = new Date("2027-03-15T00:00:00Z");

export type ChromeP256Status = "affected" | "not-affected" | "unknown";

export interface ChromeP256 {
  status: ChromeP256Status;
  /** The planned date has passed on the check's clock. The source calls it a plan, so the text never says it happened. */
  enforced: boolean;
  /** Short text for the summary, e.g. "Affected: Chrome plans to stop trusting this chain on March 15, 2027". */
  label: string;
  /** CA certificates on the path with an ECDSA P-256 key. */
  p256Cas: CertInfo[];
  /** Card text when affected, otherwise the reason for the status. */
  detail: string;
  recommendation: string | null;
}

/** A CA certificate (not the server certificate) with an ECDSA P-256 key. */
export const isP256Ca = (c: CertInfo) => c.role !== "server" && c.keyType === "ec" && c.curve === "P-256";

export function chromeP256(f: TlsFacts, now: Date): ChromeP256 {
  const enforced = now.getTime() >= CHROME_P256_DEADLINE.getTime();
  const p256Cas = f.certificates.filter(isP256Ca);
  const base = { enforced, p256Cas, recommendation: null };
  if (!f.authorized || !f.rootFound) {
    return {
      ...base,
      status: "unknown",
      label: "Could not tell",
      detail: "The chain did not validate or did not lead to a root, so we could not tell whether the change applies.",
    };
  }
  if (p256Cas.length === 0) {
    return {
      ...base,
      status: "not-affected",
      label: "Not affected by the P-256 change",
      detail:
        "No CA certificate in the chain our check saw has an ECDSA P-256 key. Chrome uses its own root store and builds its own path, so it can choose a different chain.",
    };
  }
  const names = p256Cas.map((c) => c.subject).join(", ");
  return {
    enforced,
    p256Cas,
    status: "affected",
    label: enforced ? "Affected: Chrome's planned date (March 15, 2027) has passed" : "Affected: Chrome plans to stop trusting this chain on March 15, 2027",
    detail: `In the chain our check saw, ${names} ${p256Cas.length === 1 ? "is a CA certificate" : "are CA certificates"} with an ECDSA P-256 key. ${
      enforced
        ? "Chrome's planned date (March 15, 2027) has passed. The Chrome Root Program expects Chrome 164 and later to reject certificates whose chain to a Chrome root relies on such a CA certificate, and affected sites to show a certificate error."
        : "From March 15, 2027, Chrome plans to block certificates whose chain to a Chrome root relies on such a CA certificate, and affected sites will show a certificate error."
    } The Chrome Root Program links this to the move to post-quantum cryptography. It is not a quantum break. Separately, the U.S. government named P-256 for accelerated replacement, so the report rates P-256 keys High. Chrome builds its own path and can choose a different chain, so this result is based on the chain our check saw.`,
    recommendation:
      "Ask your certificate authority or hosting provider for a certificate from a chain without P-256 CA keys (the Chrome Root Program recommends P-384, or RSA of at least 3072 bits)" +
      (enforced ? "." : ", and install it before March 15, 2027."),
  };
}

export interface TlsReport {
  overall: Severity;
  keyExchange: KeyExchange;
  findings: Finding[];
  recommendations: string[];
}

export function buildTlsReport(f: TlsFacts): TlsReport {
  const findings: Finding[] = [];
  const recommendations: string[] = [];
  const kind = keyExchangeKind(f);
  const kex = `\`${keyExchangeLabel(f)}\``;
  const tls12 = f.protocol === "TLSv1.2";

  if (kind === "pq") {
    findings.push({
      severity: "none",
      title: "Post-quantum key exchange",
      detail: `The server chose ${kex}, which combines a classic method with ML-KEM, a post-quantum standard (NIST FIPS 203). Traffic recorded today from connections like this should stay private even if a large quantum computer is built later.`,
      count: 0,
    });
  } else if (kind === "classical") {
    const noFs = keyExchangeLabel(f) === "RSA key transport" ? " This method also has no forward secrecy: anyone who gets the server's private key later can decrypt recorded traffic, even without a quantum computer." : "";
    const usg = isUsgKeyExchange(f)
      ? ` ${kex} is also on the U.S. government's accelerated list: on December 30, 2026, it said elliptic curves other than P-384 and P-521 should move to post-quantum cryptography quickly. Traffic recorded today is exposed for as long as it stays sensitive.`
      : "";
    findings.push({
      severity: isUsgKeyExchange(f) ? "high" : "moderate",
      title: "No post-quantum key exchange",
      detail: `Our check offered the post-quantum ${"`X25519MLKEM768`"}, but the server chose ${kex}, a classic method. Someone who records this traffic today could decrypt it later with a large quantum computer ("harvest now, decrypt later"). Nothing is broken today.${noFs}${usg}`,
      count: 0,
      ...(usg ? { usg: true as const } : {}),
    });
  } else {
    findings.push({
      severity: "info",
      title: "Key exchange not known",
      detail: "We could not find out which key exchange the server chose, so we did not rate it.",
      count: 0,
    });
  }

  if (tls12) {
    findings.push({
      severity: "info",
      title: "TLS 1.3 not used",
      detail: "The server chose TLS 1.2. Post-quantum hybrid key exchange needs TLS 1.3, so this connection cannot use it. TLS 1.2 is not broken.",
      count: 0,
    });
    recommendations.push("Enable TLS 1.3 on the server. Post-quantum key exchange needs it.");
  }
  if (kind !== "pq" && kind !== "unknown") {
    recommendations.push(
      "Enable `X25519MLKEM768` on the server or CDN. Many CDNs already support it. Servers built with OpenSSL 3.5 or later offer it by default, unless their configuration limits the key exchange groups.",
    );
  }

  if (!f.authorized) {
    const reason = TRUST_REASONS[f.authorizationError ?? ""] ?? `The check reported \`${f.authorizationError ?? "unknown error"}\`.`;
    findings.push({
      severity: "info",
      title: "Certificate not trusted",
      detail: `${reason} Browsers may show a warning for this site. This is not a quantum issue, but visitors cannot know they reached the real site.`,
      count: 0,
    });
    recommendations.push("Fix the certificate problem so that browsers trust the site.");
  }

  const certs = f.certificates.map((c) => ({ c, a: assessCert(c) }));
  const count = (pred: (x: (typeof certs)[number]) => boolean) => certs.filter(pred).length;
  const shortRsa = count(({ c }) => isRsa(c) && (c.keyBits ?? 0) < 2048);
  const weakSig = count(({ c }) => c.role !== "root" && !!SIGNATURES[c.signatureOid]?.weak);
  const dsa = count(({ c }) => c.keyType === "dsa");
  const usgCerts = count(({ c, a }) => a.severity === "high" && isUsgCertKey(c));
  const moderate = count(({ c, a }) => a.severity === "moderate" || (a.severity === "high" && !isUsgCertKey(c)));
  const pq = count(({ a }) => a.severity === "none");
  const unknown = count(({ a }) => a.severity === "info");

  if (shortRsa > 0) {
    findings.push({
      severity: "high",
      title: "RSA keys below 2048 bits",
      detail:
        "NIST no longer approves RSA keys below 2048 bits for new signatures (SP 800-131A), and the CA/Browser Forum Baseline Requirements require at least 2048 bits for publicly trusted certificates.",
      count: shortRsa,
    });
  }
  if (weakSig > 0) {
    findings.push({
      severity: "high",
      title: "Certificates signed with SHA-1 or MD5",
      detail: `${weakSig === 1 ? "One certificate in the chain is" : `${weakSig} certificates in the chain are`} signed with SHA-1 or MD5. NIST no longer approves SHA-1 for signatures (SP 800-131A). MD5 was never approved, and RFC 6151 says it is not acceptable for digital signatures. Attackers can create collisions for both today.`,
      count: 0,
    });
  }
  if (dsa > 0) {
    findings.push({
      severity: "high",
      title: "DSA keys",
      detail: "NIST no longer approves DSA for new signatures (FIPS 186-5).",
      count: dsa,
    });
  }
  if (usgCerts > 0) {
    findings.push({
      severity: "high",
      title: "Certificate keys the U.S. government says to replace quickly",
      detail: `These certificates have ECDSA P-256, Ed25519 or Ed448 keys. ${USG_DETAIL} Public certificate authorities do not issue post-quantum certificates yet.`,
      count: usgCerts,
      usg: true,
    });
  }
  if (shortRsa + weakSig + dsa + usgCerts > 0) {
    recommendations.push(
      "Replace the High-rated certificates with ones from a chain that uses ECDSA P-384 or RSA of at least 3072 bits, signed with SHA-256 or stronger. These are not post-quantum, but are not on the U.S. government's accelerated list, and they also meet the Chrome, Apple and Windows P-256 changes.",
    );
  }

  if (moderate > 0) {
    findings.push({
      severity: "moderate",
      title: "Certificates a future quantum computer could forge",
      detail:
        "These certificates use RSA, ECDSA or EdDSA keys. A large future quantum computer could forge them, or work out a certificate authority's private key and sign false certificates, and so pretend to be this site. Unlike the key exchange, this needs the quantum computer at the time of the attack, so traffic recorded today is not at risk from this part. Public certificate authorities do not issue post-quantum certificates yet, so nearly every website has this finding.",
      count: moderate,
    });
  }
  if (pq > 0) {
    findings.push({ severity: "none", title: "Post-quantum certificates", detail: "These certificates use a post-quantum key and signature (ML-DSA, NIST FIPS 204).", count: pq });
  }
  if (unknown > 0) {
    findings.push({ severity: "info", title: "Unrecognized certificate algorithms", detail: "We could not assess these certificates.", count: unknown });
  }

  recommendations.push(
    "Renew certificates automatically (for example with ACME), so that you can move to post-quantum certificates quickly when public certificate authorities issue them.",
  );

  const overall = findings.reduce<Severity>((acc, x) => worst(acc, x.severity), "none");
  return { overall, keyExchange: kind, findings, recommendations };
}
