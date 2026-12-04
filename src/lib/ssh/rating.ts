// Rates the algorithms an SSH server offers in its KEXINIT. Pure functions, no
// I/O and no Node.js imports, so the browser report can use this file.
//
// Sources (checked 2026-12-04):
//   Post-quantum hybrid key exchange names: OpenSSH 9.0, 9.9 and 10.0 release
//     notes (sntrup761x25519, mlkem768x25519) and draft-ietf-sshm-mlkem-hybrid-kex
//     section 2.3 (mlkem768nistp256-sha256, mlkem1024nistp384-sha384).
//   RFC 9142 lists ecdh-sha2-* (any curve) as MAY, so it is classical here.
//   RFC 9142 (key exchange guidance). Section 6: "MUST NOT" entries are
//     disallowed, "SHOULD NOT" entries are deprecated. Both are High here.
//     diffie-hellman-group14-sha1 is "MAY" ("put at the end of the list"),
//     so it is Informational.
//   RFC 8332 section 1: "ssh-rsa" (RSA with SHA-1) and "ssh-dss" are "now
//     considered deficient"; section 5.2: implementations "SHOULD start to
//     disable 'ssh-rsa' in their default configurations". OpenSSH 8.8 disabled RSA/SHA-1 signatures by
//     default ("SHA-1 ... is cryptographically broken"). OpenSSH 7.0 disabled
//     ssh-dss by default, and OpenSSH 10.0 removed "the weak DSA signature
//     algorithm".
//   RFC 8758: arcfour, arcfour128 and arcfour256 "MUST NOT be used".
//   OpenSSH 7.6 removed the blowfish and CAST ciphers (High, like DSA).
//   OpenSSH 7.4 removed 3des-cbc from the client's default list ("64-bit block
//     ciphers are not safe") but still supports it, and RFC 4253 lists it as
//     REQUIRED, so 3des-cbc is Informational.
// Rule: High needs a MUST NOT, SHOULD NOT or NOT RECOMMENDED in an RFC, or
// removal from OpenSSH. Only disabled by default is Informational.
//   RFC 4253 section 6.3 and 6.4: the "none" cipher and MAC are "NOT RECOMMENDED".
//   OpenSSH 7.2 disabled "MD5-based and truncated HMAC algorithms" by default
//     as legacy, and 7.6 removed hmac-ripemd160. No practical attack on HMAC
//     with these hashes is known, so these MACs are Informational.
// Ciphers and MACs are not quantum issues; the report labels them legacy.

import type { Finding, Severity } from "../assess";
import type { SshServerResult } from "./server";

export type Mark = "post-quantum" | "quantum-vulnerable" | "legacy" | "signal" | "unknown" | "ok";

export interface Rated {
  name: string;
  mark: Mark;
  /** Severity this one name adds to the report, or null when it adds nothing. */
  severity: Severity | null;
}

const PQ_KEX = new Set([
  "mlkem768x25519-sha256",
  "mlkem768nistp256-sha256",
  "mlkem1024nistp384-sha384",
  "sntrup761x25519-sha512",
  "sntrup761x25519-sha512@openssh.com",
]);

const CLASSICAL_KEX = new Set([
  "curve25519-sha256",
  "curve25519-sha256@libssh.org",
  "curve448-sha512",
  "ecdh-sha2-nistp256",
  "ecdh-sha2-nistp384",
  "ecdh-sha2-nistp521",
  "diffie-hellman-group-exchange-sha256",
  "diffie-hellman-group14-sha256",
  "diffie-hellman-group15-sha512",
  "diffie-hellman-group16-sha512",
  "diffie-hellman-group17-sha512",
  "diffie-hellman-group18-sha512",
  "rsa2048-sha256",
]);

/** RFC 9142: MUST NOT (rsa1024-sha1) or SHOULD NOT (the others). */
const DEPRECATED_KEX = new Set(["diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "rsa1024-sha1"]);
const DEPRECATED_GSS_KEX = /^gss-(group1-sha1|gex-sha1|group14-sha1)-/;
const CLASSICAL_GSS_KEX = /^gss-(curve25519-sha256|curve448-sha512|nistp256-sha256|nistp384-sha384|nistp521-sha512|group14-sha256|group1[5-8]-sha512)-/;
/** RFC 9142: MAY, but uses SHA-1. */
const SHA1_KEX = new Set(["diffie-hellman-group14-sha1"]);
/** Names in the kex list that signal protocol extensions, not key exchange methods. */
const KEX_SIGNALS = new Set(["ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com"]);

const PQ_HOST_KEY = new Set(["ssh-mldsa44-ed25519"]);
const CLASSICAL_HOST_KEY = new Set(
  [
    "ssh-ed25519",
    "ssh-ed448",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
  ].flatMap((n) => [n, n.replace(/(@openssh\.com)?$/, "-cert-v01@openssh.com")]),
);
const SHA1_RSA_HOST_KEY = new Set(["ssh-rsa", "ssh-rsa-cert-v01@openssh.com"]);
const DSA_HOST_KEY = new Set(["ssh-dss", "ssh-dss-cert-v01@openssh.com"]);

const RC4_CIPHERS = new Set(["arcfour", "arcfour128", "arcfour256"]);
const REMOVED_CIPHERS = new Set(["blowfish-cbc", "cast128-cbc"]);
/** OpenSSH 7.2: "MD5-based and truncated HMAC algorithms" disabled by default. */
const MD5_TRUNCATED_MACS = new Set(["hmac-md5", "hmac-md5-96", "hmac-sha1-96"].flatMap((n) => [n, `${n}-etm@openssh.com`]));
/** OpenSSH 7.6: "remove support for the hmac-ripemd160 MAC". */
const RIPEMD_MACS = new Set(["hmac-ripemd160", "hmac-ripemd160@openssh.com", "hmac-ripemd160-etm@openssh.com"]);

export function rateKex(name: string): Rated {
  if (PQ_KEX.has(name)) return { name, mark: "post-quantum", severity: null };
  if (DEPRECATED_KEX.has(name) || DEPRECATED_GSS_KEX.test(name)) return { name, mark: "legacy", severity: "high" };
  if (SHA1_KEX.has(name)) return { name, mark: "legacy", severity: "info" };
  if (CLASSICAL_KEX.has(name) || CLASSICAL_GSS_KEX.test(name) || name.startsWith("ecdh-sha2-")) return { name, mark: "quantum-vulnerable", severity: "moderate" };
  if (KEX_SIGNALS.has(name)) return { name, mark: "signal", severity: null };
  return { name, mark: "unknown", severity: "info" };
}

export function rateHostKey(name: string): Rated {
  if (PQ_HOST_KEY.has(name)) return { name, mark: "post-quantum", severity: null };
  if (SHA1_RSA_HOST_KEY.has(name) || DSA_HOST_KEY.has(name)) return { name, mark: "legacy", severity: "high" };
  if (CLASSICAL_HOST_KEY.has(name)) return { name, mark: "quantum-vulnerable", severity: "moderate" };
  return { name, mark: "unknown", severity: "info" };
}

export function rateCipher(name: string): Rated {
  if (RC4_CIPHERS.has(name) || REMOVED_CIPHERS.has(name) || name === "none") return { name, mark: "legacy", severity: "high" };
  if (name === "3des-cbc") return { name, mark: "legacy", severity: "info" };
  return { name, mark: "ok", severity: null };
}

export function rateMac(name: string): Rated {
  if (name === "none") return { name, mark: "legacy", severity: "high" };
  if (MD5_TRUNCATED_MACS.has(name) || RIPEMD_MACS.has(name)) return { name, mark: "legacy", severity: "info" };
  return { name, mark: "ok", severity: null };
}

export interface SshServerReport {
  overall: Severity;
  /** Whether the server offers a post-quantum hybrid key exchange. */
  pqKex: string[];
  findings: Finding[];
  recommendations: string[];
}

const ORDER: Severity[] = ["high", "moderate", "info", "none"];
const worst = (a: Severity, b: Severity) => (ORDER.indexOf(a) <= ORDER.indexOf(b) ? a : b);
/** "`a`, `b` and `c`", so the UI shows each name as code. */
const names = (list: string[]) => {
  const q = list.map((n) => `\`${n}\``);
  return q.length > 1 ? `${q.slice(0, -1).join(", ")} and ${q[q.length - 1]}` : (q[0] ?? "");
};

export function buildSshServerReport(r: SshServerResult): SshServerReport {
  const findings: Finding[] = [];
  const recommendations: string[] = [];
  const add = (severity: Severity, title: string, detail: string) => findings.push({ severity, title, detail, count: 0 });
  const pick = (list: string[], rate: (n: string) => Rated, test: (x: Rated) => boolean) => list.map(rate).filter(test).map((x) => x.name);

  // Key exchange: protects recorded sessions, so it is the most important part.
  const pqKex = pick(r.kex, rateKex, (x) => x.mark === "post-quantum");
  const classicalKex = pick(r.kex, rateKex, (x) => x.mark === "quantum-vulnerable" || x.mark === "legacy");
  if (pqKex.length > 0) {
    const clients: string[] = [];
    if (pqKex.includes("sntrup761x25519-sha512@openssh.com")) clients.push("OpenSSH 9.0 to 9.9 use `sntrup761x25519-sha512@openssh.com` by default");
    if (pqKex.includes("mlkem768x25519-sha256")) clients.push("OpenSSH 9.9 and later support `mlkem768x25519-sha256`, and 10.0 and later prefer it");
    add(
      "none",
      "Post-quantum key exchange available",
      `This server offers ${names(pqKex)}, which combine${pqKex.length === 1 ? "s" : ""} a classic method with a post-quantum one. The client chooses the method${clients.length ? `: ${clients.join(", and ")}` : ""}. A client that supports none of these falls back to a classic method, which a large future quantum computer could break.`,
    );
  } else if (classicalKex.length > 0) {
    add(
      "moderate",
      "No post-quantum key exchange",
      'This server offers only classic key exchange methods. Someone who records SSH sessions with this server today could decrypt them later with a large quantum computer ("harvest now, decrypt later"). Nothing is broken today.',
    );
    recommendations.push(
      "Upgrade the server to OpenSSH 10.0 or later, which offers `mlkem768x25519-sha256` by default. For other SSH servers, check whether they support ML-KEM key exchange.",
    );
  }

  const deprecatedKex = pick(r.kex, rateKex, (x) => x.mark === "legacy" && x.severity === "high");
  if (deprecatedKex.length > 0) {
    add(
      "high",
      "Deprecated key exchange methods offered",
      `This server offers ${names(deprecatedKex)}. RFC 9142 says these methods should not or must not be used: they rely on SHA-1, or on a 1024-bit group or key that is weak today. An old client could pick one of them.`,
    );
    recommendations.push(`Remove ${names(deprecatedKex)} from the server's key exchange list (\`KexAlgorithms\` in OpenSSH).`);
  }
  const sha1Kex = pick(r.kex, rateKex, (x) => x.mark === "legacy" && x.severity === "info");
  if (sha1Kex.length > 0) {
    add(
      "info",
      "SHA-1 key exchange offered for old clients",
      `This server offers ${names(sha1Kex)}. RFC 9142 still allows it for old clients but says to put it at the end of the list, because it uses SHA-1.`,
    );
  }
  const unknownKex = pick(r.kex, rateKex, (x) => x.mark === "unknown");
  if (unknownKex.length > 0) add("info", "Unrecognized key exchange methods", `We do not recognize ${names(unknownKex)}, so we could not rate them.`);

  // Host keys: a forgery needs a quantum computer during the connection.
  const pqHostKey = pick(r.hostKey, rateHostKey, (x) => x.mark === "post-quantum");
  const classicalHostKey = pick(r.hostKey, rateHostKey, (x) => x.mark === "quantum-vulnerable" || x.mark === "legacy");
  if (classicalHostKey.length > 0) {
    add(
      "moderate",
      "Host key algorithms a future quantum computer could forge",
      "The server proves its identity with a host key signature. A large future quantum computer could forge RSA, ECDSA and EdDSA signatures and so impersonate the server. It would have to do this during the connection, so sessions recorded today are not at risk from this part.",
    );
  }
  if (pqHostKey.length > 0) {
    add("none", "Post-quantum host key algorithm offered", `This server offers ${names(pqHostKey)}, a hybrid of ML-DSA-44 and Ed25519. Only recent clients support it.`);
  }

  if (r.hostKey.some((n) => SHA1_RSA_HOST_KEY.has(n))) {
    add(
      "high",
      "SHA-1 RSA signatures offered",
      "This server offers `ssh-rsa`, which signs with SHA-1. RFC 8332 calls it deficient and says implementations should start to turn it off by default; OpenSSH 8.8 did so because SHA-1 is broken. Modern clients use `rsa-sha2-256` or `rsa-sha2-512` with the same RSA key; only old clients pick `ssh-rsa`.",
    );
    recommendations.push("Remove `ssh-rsa` from the server's host key algorithms (`HostKeyAlgorithms` in OpenSSH). The RSA key stays usable with `rsa-sha2-256` and `rsa-sha2-512`.");
  }
  if (r.hostKey.some((n) => DSA_HOST_KEY.has(n))) {
    add(
      "high",
      "DSA host key offered",
      "This server offers `ssh-dss` (DSA). DSA in SSH is limited to 1024-bit keys and SHA-1. OpenSSH turned it off by default in version 7.0 and removed it in version 10.0.",
    );
    recommendations.push("Remove the DSA host key and `ssh-dss` from the server configuration.");
  }
  const unknownHostKey = pick(r.hostKey, rateHostKey, (x) => x.mark === "unknown");
  if (unknownHostKey.length > 0) add("info", "Unrecognized host key algorithms", `We do not recognize ${names(unknownHostKey)}, so we could not rate them.`);

  // Ciphers and MACs: legacy problems, not quantum ones.
  const badCiphers = pick(r.ciphers, rateCipher, (x) => x.mark === "legacy");
  if (badCiphers.length > 0) {
    const why = [
      badCiphers.some((n) => RC4_CIPHERS.has(n)) && "RC4 (`arcfour`) must not be used in SSH (RFC 8758)",
      badCiphers.some((n) => REMOVED_CIPHERS.has(n)) && "OpenSSH removed Blowfish and CAST in version 7.6",
      badCiphers.includes("3des-cbc") && "OpenSSH stopped offering `3des-cbc` by default in version 7.4, because 64-bit block ciphers are not safe",
      badCiphers.includes("none") && "`none` means no encryption",
    ].filter(Boolean);
    const high = badCiphers.some((n) => rateCipher(n).severity === "high");
    add(high ? "high" : "info", "Legacy ciphers offered", `This server offers ${names(badCiphers)}. ${why.join("; ")}. This is not a quantum issue.`);
    recommendations.push(`Remove ${names(badCiphers)} from the server's cipher list (\`Ciphers\` in OpenSSH).`);
  }
  const badMacs = pick(r.macs, rateMac, (x) => x.mark === "legacy");
  if (badMacs.length > 0) {
    const none = badMacs.includes("none");
    const why = [
      badMacs.some((n) => MD5_TRUNCATED_MACS.has(n)) && "OpenSSH turned off MD5-based and truncated MACs by default in version 7.2, as legacy algorithms",
      badMacs.some((n) => RIPEMD_MACS.has(n)) && "OpenSSH removed `hmac-ripemd160` in version 7.6",
      none && "`none` means no integrity protection",
    ].filter(Boolean);
    add(none ? "high" : "info", "Legacy MAC algorithms offered", `This server offers ${names(badMacs)}. ${why.join("; ")}. This is not a quantum issue.`);
    recommendations.push(`Remove ${names(badMacs)} from the server's MAC list (\`MACs\` in OpenSSH).`);
  }

  if (classicalHostKey.length > 0 && pqHostKey.length === 0) {
    recommendations.push("No change is needed for host keys now. Add a post-quantum host key when your SSH server and clients support one.");
  }
  recommendations.push("Follow expert sources such as the Cryptography Incident Review Group (cirg.org) for verified news on cryptanalysis.");

  const overall = findings.reduce<Severity>((acc, x) => worst(acc, x.severity), "none");
  return { overall, pqKex, findings, recommendations };
}
