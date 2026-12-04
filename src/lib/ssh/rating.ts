// Rates the algorithms an SSH server offers in its KEXINIT. Pure functions, no
// I/O and no Node.js imports, so the browser report can use this file.
//
// The client chooses from the server's offer, and current clients never choose
// a legacy algorithm when a better one is offered. So legacy names are High
// only when a category (key exchange, host key, cipher, MAC) has no other
// option, and every client must use a weak algorithm. Next to acceptable
// options they are Informational: offered for old clients.
//
// Weak means one of these sources says so (checked 2026-12-04):
//   RFC 9142 (key exchange): "MUST NOT" (rsa1024-sha1) or "SHOULD NOT",
//     which section 6 calls deprecated (diffie-hellman-group1-sha1,
//     diffie-hellman-group-exchange-sha1, gss-*-sha1-*).
//   RFC 8332 section 1: "ssh-rsa" (RSA with SHA-1) and "ssh-dss" are "now
//     considered deficient"; section 5.2: implementations "SHOULD start to
//     disable 'ssh-rsa' in their default configurations". OpenSSH 8.8 disabled
//     RSA/SHA-1 signatures by default ("SHA-1 ... is cryptographically
//     broken"). OpenSSH 7.0 disabled ssh-dss by default, and 10.0 removed "the
//     weak DSA signature algorithm".
//   RFC 8758: arcfour, arcfour128 and arcfour256 "MUST NOT be used".
//   OpenSSH 7.6 removed the blowfish and CAST ciphers and hmac-ripemd160.
//   RFC 4253 sections 6.3 and 6.4: the "none" cipher and MAC are "NOT RECOMMENDED".
// Legacy but not weak, so never more than Informational:
//   diffie-hellman-group14-sha1: RFC 9142 "MAY" ("put at the end of the list");
//     OpenSSH 8.2 removed it from the default proposal.
//   3des-cbc: RFC 4253 lists it as REQUIRED; OpenSSH 7.4 removed it from the
//     client's default proposal ("64-bit block ciphers are not safe").
//   MD5-based and truncated MACs: OpenSSH 7.2 disabled them by default. No
//     practical attack on HMAC with these hashes is known.
// Post-quantum hybrid key exchange names: OpenSSH 9.0, 9.9 and 10.0 release
// notes (sntrup761x25519, mlkem768x25519) and draft-ietf-sshm-mlkem-hybrid-kex
// section 2.3 (mlkem768nistp256-sha256, mlkem1024nistp384-sha384). RFC 9142
// lists ecdh-sha2-* (any curve) as MAY, so it is classical here.
// Ciphers and MACs are not quantum issues; the report labels them legacy.

import type { Finding, Severity } from "../assess";
import type { SshServerResult } from "./server";

export type Mark = "post-quantum" | "quantum-vulnerable" | "legacy" | "signal" | "unknown" | "ok";

export interface Rated {
  name: string;
  mark: Mark;
  /** For legacy names: a source calls it weak or deprecated, so it is High when nothing else is offered. */
  weak?: boolean;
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

/** OpenSSH 10.6 (myproposal.h lists both names in the default host key algorithms). */
const PQ_HOST_KEY = new Set(["ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"]);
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
  if (PQ_KEX.has(name)) return { name, mark: "post-quantum" };
  if (DEPRECATED_KEX.has(name) || DEPRECATED_GSS_KEX.test(name)) return { name, mark: "legacy", weak: true };
  if (SHA1_KEX.has(name)) return { name, mark: "legacy" };
  if (CLASSICAL_KEX.has(name) || CLASSICAL_GSS_KEX.test(name) || name.startsWith("ecdh-sha2-")) return { name, mark: "quantum-vulnerable" };
  if (KEX_SIGNALS.has(name)) return { name, mark: "signal" };
  return { name, mark: "unknown" };
}

export function rateHostKey(name: string): Rated {
  if (PQ_HOST_KEY.has(name)) return { name, mark: "post-quantum" };
  if (SHA1_RSA_HOST_KEY.has(name) || DSA_HOST_KEY.has(name)) return { name, mark: "legacy", weak: true };
  if (CLASSICAL_HOST_KEY.has(name)) return { name, mark: "quantum-vulnerable" };
  return { name, mark: "unknown" };
}

export function rateCipher(name: string): Rated {
  if (RC4_CIPHERS.has(name) || REMOVED_CIPHERS.has(name) || name === "none") return { name, mark: "legacy", weak: true };
  if (name === "3des-cbc") return { name, mark: "legacy" };
  return { name, mark: "ok" };
}

export function rateMac(name: string): Rated {
  if (name === "none" || RIPEMD_MACS.has(name)) return { name, mark: "legacy", weak: true };
  if (MD5_TRUNCATED_MACS.has(name)) return { name, mark: "legacy" };
  return { name, mark: "ok" };
}

/** Ciphers with built-in integrity: with one of these, the MAC list is not used. */
const AEAD_CIPHERS = new Set(["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"]);

export interface SshServerReport {
  overall: Severity;
  /** The post-quantum hybrid key exchange methods the server offers. */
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
const sentence = (parts: (string | false)[]) => parts.filter(Boolean).join("; ");

interface Category {
  rated: Rated[];
  /** Plural noun for titles, e.g. "key exchange methods". */
  noun: string;
  /** The OpenSSH option that sets this list. */
  option: string;
  /** Why the legacy names offered are legacy, with sources. */
  why: (legacy: string[]) => string;
  /** What to enable when nothing acceptable is offered. */
  fix: string;
  /** False when a weak-only list still does not force a weak choice (MACs next to an AEAD cipher). */
  forced?: boolean;
  quantum?: boolean;
}

export function buildSshServerReport(r: SshServerResult): SshServerReport {
  const findings: Finding[] = [];
  const recommendations: string[] = [];
  const add = (severity: Severity, title: string, detail: string) => findings.push({ severity, title, detail, count: 0 });
  const kex = r.kex.map(rateKex);
  const hostKey = r.hostKey.map(rateHostKey);
  const of = (list: Rated[], mark: Mark) => list.filter((x) => x.mark === mark).map((x) => x.name);

  /** One finding per category for its legacy names: High only when every client must use a weak one. */
  function legacy(c: Category) {
    const offered = c.rated.filter((x) => x.mark !== "signal");
    const old = of(offered, "legacy");
    if (old.length === 0) return;
    const onlyWeak = offered.every((x) => x.weak) && c.forced !== false;
    const issue = c.quantum ? "" : " This is not a quantum issue.";
    if (onlyWeak) {
      add("high", `Only weak ${c.noun} offered`, `This server offers only ${names(old)}. ${c.why(old)}. Every client must use one of them.${issue}`);
      recommendations.push(`${c.fix} Then remove ${names(old)} (\`${c.option}\` in OpenSSH).`);
    } else {
      add(
        "info",
        `Legacy ${c.noun} offered for old clients`,
        `This server also offers ${names(old)}. ${c.why(old)}. Current OpenSSH clients do not offer them by default, so only old clients could use them.${issue}`,
      );
      recommendations.push(`Clean up: remove ${names(old)} from the server's list (\`${c.option}\` in OpenSSH). Modern clients do not need them.`);
    }
  }

  // Key exchange: protects recorded sessions, so it is the most important part.
  const pqKex = of(kex, "post-quantum");
  if (pqKex.length > 0) {
    const clients: string[] = [];
    if (pqKex.includes("sntrup761x25519-sha512@openssh.com")) clients.push("OpenSSH 9.0 to 9.9 use `sntrup761x25519-sha512@openssh.com` by default");
    if (pqKex.includes("mlkem768x25519-sha256")) clients.push("OpenSSH 9.9 and later support `mlkem768x25519-sha256`, and 10.0 and later prefer it");
    add(
      "none",
      "Post-quantum key exchange available",
      `This server offers ${names(pqKex)}, which combine${pqKex.length === 1 ? "s" : ""} a classic method with a post-quantum one. The client chooses the method${clients.length ? `: ${clients.join(", and ")}` : ""}. A client that supports none of these falls back to a classic method, which a large future quantum computer could break.`,
    );
  } else if (kex.some((x) => x.mark === "quantum-vulnerable" || x.mark === "legacy")) {
    add(
      "moderate",
      "No post-quantum key exchange",
      'This server offers only classic key exchange methods. Someone who records SSH sessions with this server today could decrypt them later with a large quantum computer ("harvest now, decrypt later"). Nothing is broken today.',
    );
    recommendations.push(
      "Upgrade the server to OpenSSH 10.0 or later, which offers `mlkem768x25519-sha256` by default. For other SSH servers, check whether they support ML-KEM key exchange.",
    );
  }
  legacy({
    rated: kex,
    noun: "key exchange methods",
    option: "KexAlgorithms",
    quantum: true,
    why: (old) =>
      sentence([
        old.some((n) => rateKex(n).weak) && "RFC 9142 says methods that use SHA-1 or a 1024-bit group or key should not or must not be used",
        old.includes("diffie-hellman-group14-sha1") && "RFC 9142 still allows `diffie-hellman-group14-sha1` but says to put it last, because it uses SHA-1",
      ]),
    fix: "Enable a current key exchange method such as `mlkem768x25519-sha256` or `curve25519-sha256`.",
  });
  const unknownKex = of(kex, "unknown");
  if (unknownKex.length > 0) add("info", "Unrecognized key exchange methods", `We do not recognize ${names(unknownKex)}, so we could not rate them.`);

  // Host keys: a forgery needs a quantum computer during the connection.
  const pqHostKey = of(hostKey, "post-quantum");
  const classicalHostKey = hostKey.filter((x) => x.mark === "quantum-vulnerable" || x.mark === "legacy");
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
  legacy({
    rated: hostKey,
    noun: "host key algorithms",
    option: "HostKeyAlgorithms",
    why: (old) =>
      sentence([
        old.some((n) => SHA1_RSA_HOST_KEY.has(n)) &&
          "`ssh-rsa` is the name for RSA signatures with SHA-1, not for the RSA key type: RFC 8332 calls it deficient, and OpenSSH 8.8 turned it off by default because SHA-1 is broken. A client can use the same RSA key with `rsa-sha2-256` or `rsa-sha2-512`",
        old.some((n) => DSA_HOST_KEY.has(n)) && "DSA (`ssh-dss`) is limited to 1024-bit keys and SHA-1: OpenSSH turned it off by default in version 7.0 and removed it in version 10.0",
      ]),
    fix: "Offer `rsa-sha2-512` and `rsa-sha2-256` for the RSA key, or add an Ed25519 host key.",
  });
  const unknownHostKey = of(hostKey, "unknown");
  if (unknownHostKey.length > 0) add("info", "Unrecognized host key algorithms", `We do not recognize ${names(unknownHostKey)}, so we could not rate them.`);

  // Ciphers and MACs: legacy problems, not quantum ones.
  legacy({
    rated: r.ciphers.map(rateCipher),
    noun: "ciphers",
    option: "Ciphers",
    why: (old) =>
      sentence([
        old.some((n) => RC4_CIPHERS.has(n)) && "RC4 (`arcfour`) must not be used in SSH (RFC 8758)",
        old.some((n) => REMOVED_CIPHERS.has(n)) && "OpenSSH removed Blowfish and CAST in version 7.6",
        old.includes("3des-cbc") && "OpenSSH stopped offering `3des-cbc` by default in version 7.4, because 64-bit block ciphers are not safe",
        old.includes("none") && "`none` means no encryption",
      ]),
    fix: "Enable a current cipher such as `aes128-gcm@openssh.com` or `chacha20-poly1305@openssh.com`.",
  });
  legacy({
    rated: r.macs.map(rateMac),
    noun: "MAC algorithms",
    option: "MACs",
    forced: !r.ciphers.some((n) => AEAD_CIPHERS.has(n)),
    why: (old) =>
      sentence([
        old.some((n) => MD5_TRUNCATED_MACS.has(n)) && "OpenSSH turned off MD5-based and truncated MACs by default in version 7.2, as legacy algorithms",
        old.some((n) => RIPEMD_MACS.has(n)) && "OpenSSH removed `hmac-ripemd160` in version 7.6",
        old.includes("none") && "`none` means no integrity protection",
      ]),
    fix: "Enable a current MAC such as `hmac-sha2-256-etm@openssh.com`.",
  });

  if (classicalHostKey.length > 0 && pqHostKey.length === 0) {
    recommendations.push("No change is needed for host keys now. Add a post-quantum host key when your SSH server and clients support one.");
  }
  recommendations.push("Follow expert sources such as the Cryptography Incident Review Group (cirg.org) for verified news on cryptanalysis.");

  const overall = findings.reduce<Severity>((acc, x) => worst(acc, x.severity), "none");
  return { overall, pqKex, findings, recommendations };
}
