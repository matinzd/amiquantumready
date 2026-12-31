// Turns parsed keys into findings. Pure functions, no I/O.
//
// Severity model:
//   high      Weak or deprecated today (DSA, RSA below 2048 bits), or named for
//             accelerated replacement by the U.S. government (ECDSA P-256 and
//             Ed25519 keys, see ./usg.ts). Source for RSA: NIST no longer
//             approves 1024- and 1536-bit RSA for signature generation
//             (csrc.nist.gov CAVP validation notes, SP 800-131A).
//   moderate  Not broken today, but a large future quantum computer running
//             Shor's algorithm could recover the private key. This covers RSA
//             2048+ and ECDSA P-384 and P-521 keys, because no code host
//             accepts a post-quantum SSH key type yet.
//
// Platform-specific facts (minimum RSA size, key exchange) come from
// ./platforms.ts, so the report only states what was checked for that host.
//   info      Context that needs no immediate action.
//   none      Nothing to assess (no public keys found).

import type { Platform } from "./platforms";
import type { ParsedKey } from "./ssh/parse";
import { USG_DETAIL, USG_SUMMARY, isUsgCurve } from "./usg";

export type Severity = "high" | "moderate" | "info" | "none";

export const SEVERITY_ORDER: Severity[] = ["high", "moderate", "info", "none"];

export const SEVERITY_LABEL: Record<Severity, string> = {
  high: "High",
  moderate: "Moderate",
  info: "Informational",
  none: "No findings",
};

export interface KeyAssessment {
  severity: Severity;
  algorithm: string;
  summary: string;
}

export interface Finding {
  severity: Severity;
  title: string;
  detail: string;
  /** Number of keys this finding applies to (0 for general notes). */
  count: number;
  /** High only because the U.S. government named the algorithm for accelerated replacement (./usg.ts), not because it is weak today. */
  usg?: true;
}

/** True when a High finding is weak or deprecated today, not only on the U.S. government's accelerated list. */
export const weakToday = (findings: Finding[]) => findings.some((f) => f.severity === "high" && !f.usg);

export interface Report {
  overall: Severity;
  keyCount: number;
  algorithms: Record<string, number>;
  findings: Finding[];
  recommendations: string[];
}

export function algorithmName(key: ParsedKey): string {
  const hw = key.hardwareBacked ? " (security key)" : "";
  switch (key.family) {
    case "rsa":
      return `RSA ${key.bits}-bit`;
    case "dsa":
      return `DSA ${key.bits}-bit`;
    case "ecdsa":
      return `ECDSA ${key.curve ?? "unknown curve"}${hw}`;
    case "ed25519":
      return `Ed25519${hw}`;
    default:
      return `Unknown (${key.type})`;
  }
}

/** ECDSA P-256 and Ed25519 keys, including security keys: named for accelerated replacement (./usg.ts). */
export const isUsgKey = (key: ParsedKey) => key.family === "ed25519" || (key.family === "ecdsa" && isUsgCurve(key.curve));

export function assessKey(key: ParsedKey, platform: Platform): KeyAssessment {
  const algorithm = algorithmName(key);
  const bits = key.bits ?? 0;

  if (key.family === "dsa") {
    return { severity: "high", algorithm, summary: "DSA is deprecated, and recent versions of OpenSSH no longer support it." };
  }
  if (key.family === "rsa" && bits < 2048) {
    return { severity: "high", algorithm, summary: "RSA below 2048 bits is deprecated: NIST no longer approves it for new signatures." };
  }
  if (isUsgKey(key)) return { severity: "high", algorithm, summary: USG_SUMMARY };
  const min = platform.rsaMinimum?.bits;
  if (key.family === "rsa" && min && bits < min) {
    return {
      severity: "moderate",
      algorithm,
      summary: `Quantum-vulnerable. Also below ${platform.name}'s ${min}-bit minimum for newly uploaded RSA keys.`,
    };
  }
  if (key.family === "unknown") {
    return { severity: "info", algorithm, summary: "We do not recognize this key type, so we could not assess it." };
  }
  return {
    severity: "moderate",
    algorithm,
    summary: "Not broken today. A large future quantum computer could recover the private key.",
  };
}

const worst = (a: Severity, b: Severity) => (SEVERITY_ORDER.indexOf(a) <= SEVERITY_ORDER.indexOf(b) ? a : b);

/**
 * `keys` are the active keys to rate. `unreadable` counts listed keys that could
 * not be parsed, and `expired` counts keys the host marks as expired: neither is
 * rated, but both are reported.
 */
export function buildReport(
  keys: ParsedKey[],
  platform: Platform,
  { unreadable = 0, expired = 0 }: { unreadable?: number; expired?: number } = {},
): Report {
  const { name } = platform;
  const assessed = keys.map((k) => ({ key: k, ...assessKey(k, platform) }));
  const algorithms: Record<string, number> = {};
  for (const a of assessed) algorithms[a.algorithm] = (algorithms[a.algorithm] ?? 0) + 1;

  const count = (pred: (a: (typeof assessed)[number]) => boolean) => assessed.filter(pred).length;
  const bits = (k: ParsedKey) => k.bits ?? 0;

  const dsa = count((a) => a.key.family === "dsa");
  const weakRsa = count((a) => a.key.family === "rsa" && bits(a.key) < 2048);
  const min = platform.rsaMinimum?.bits ?? 0;
  const midRsa = count((a) => a.key.family === "rsa" && bits(a.key) >= 2048 && bits(a.key) < min);
  const usg = count((a) => isUsgKey(a.key));
  const quantum = count((a) => a.key.family !== "unknown");
  const unknown = count((a) => a.key.family === "unknown");
  const hardware = count((a) => a.key.hardwareBacked);

  const findings: Finding[] = [];
  const recommendations: string[] = [];

  const expiredFinding: Finding = {
    severity: "info",
    title: "Expired keys",
    detail: `${name} marks these keys as expired, so they can no longer be used. They are not included in the rating. Delete them to keep your key list clean.`,
    count: expired,
  };

  if (keys.length === 0 && (unreadable > 0 || expired > 0)) {
    if (unreadable > 0)
      findings.push({
        severity: "info",
        title: "Keys found, but they could not be read",
        detail: `${name} lists public SSH keys for this account, but none of them could be parsed, so we could not assess them. Check them manually with \`ssh-keygen -lf\`.`,
        count: unreadable,
      });
    if (expired > 0) findings.push(expiredFinding);
    return { overall: "info", keyCount: 0, algorithms, findings, recommendations };
  }

  if (keys.length === 0) {
    findings.push({
      severity: "none",
      title: "No public SSH keys found",
      detail:
        "This account lists no public SSH keys, so there is nothing to assess here. This does not make the account quantum-safe. We only look at public SSH and GPG keys.",
      count: 0,
    });
    recommendations.push(
      `If you use SSH with ${name} from another account or through a deploy key, check those keys too.`,
    );
    return { overall: "none", keyCount: 0, algorithms, findings, recommendations };
  }

  if (dsa > 0) {
    findings.push({
      severity: "high",
      title: "DSA keys found",
      detail: "DSA keys are deprecated, and recent versions of OpenSSH no longer support them.",
      count: dsa,
    });
  }
  if (weakRsa > 0) {
    findings.push({
      severity: "high",
      title: "RSA keys below 2048 bits",
      detail: "NIST no longer approves RSA keys below 2048 bits for new signatures. They have a much smaller safety margin than longer keys, even before any quantum computer.",
      count: weakRsa,
    });
  }
  if (usg > 0) {
    findings.push({
      severity: "high",
      title: "Keys the U.S. government says to replace quickly",
      detail: `These are ECDSA P-256 or Ed25519 keys. ${USG_DETAIL} ${name} accepts no post-quantum SSH key type yet, so the nearest replacement is a key that is not on that list, such as ECDSA P-384. It is still quantum-vulnerable.`,
      count: usg,
      usg: true,
    });
  }
  if (dsa + weakRsa + usg > 0) {
    recommendations.push(
      `Replace the High-severity keys. Generate a new key with \`ssh-keygen -t ecdsa -b 384\` (ECDSA P-384), add it to ${name}, then delete the old key. P-384 is not post-quantum, but it is not on the U.S. government's accelerated list.`,
    );
  }

  if (quantum > 0) findings.push({
    severity: "moderate",
    title: "Keys that a future quantum computer could break",
    detail:
      "RSA, ECDSA and Ed25519 are all based on problems that Shor's algorithm solves on a large quantum computer. No such computer exists today. If one is built, an attacker could compute your private key from this public key and sign in as you while the key is still on your account.",
    count: quantum,
  });

  if (midRsa > 0 && platform.rsaMinimum) {
    const { bits: minBits, since } = platform.rsaMinimum;
    findings.push({
      severity: "moderate",
      title: `RSA keys between 2048 and ${minBits - 1} bits`,
      detail: `These keys still work and are not known to be broken. Since ${since}, ${name} requires new RSA keys to be at least ${minBits} bits. A longer RSA key only adds protection against classical attacks, not against quantum attacks.`,
      count: midRsa,
    });
    recommendations.push(
      `Plan to replace RSA keys below ${minBits} bits, with an RSA key of at least ${minBits} bits or an ECDSA P-384 key. Neither is post-quantum.`,
    );
  }

  if (expired > 0) findings.push(expiredFinding);

  if (unknown > 0) {
    findings.push({
      severity: "info",
      title: "Unrecognized key types",
      detail: "We could not identify these keys. Check them manually with `ssh-keygen -lf`.",
      count: unknown,
    });
  }

  if (hardware > 0) {
    findings.push({
      severity: "info",
      title: "Hardware security keys in use",
      detail:
        "These keys live on a FIDO security key, which protects the private key from theft. This is good practice, but the algorithm is still quantum-vulnerable. OpenSSH security keys only use ECDSA P-256 or Ed25519, both on the U.S. government's accelerated list, so there is no other security key type to move to yet.",
      count: hardware,
    });
  }

  findings.push({
    severity: "info",
    title: `Post-quantum SSH keys are not available on ${name} yet`,
    detail: `As of ${platform.checked}, ${name} does not accept any post-quantum SSH key type, so every key it can show is quantum-vulnerable. ${name} already protects the SSH connection itself with post-quantum hybrid key exchange (${platform.pqKex.map((k) => `\`${k}\``).join(" and ")}) on ${platform.host}.`,
    count: 0,
  });

  recommendations.push(
    `Delete keys you no longer use in ${platform.keySettings}. Fewer keys means fewer targets.`,
    `Keep OpenSSH up to date. Recent versions use post-quantum key exchange with ${name} automatically, which protects recorded sessions from later decryption.`,
    `Rotate your keys regularly, and switch to a post-quantum key type when ${name} supports one.`,
    "Follow expert sources such as the Cryptography Incident Review Group (cirg.org) for verified news on cryptanalysis.",
  );

  const overall = findings.reduce<Severity>((acc, f) => worst(acc, f.severity), "info");
  return { overall, keyCount: keys.length, algorithms, findings, recommendations };
}
