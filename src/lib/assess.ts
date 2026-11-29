// Turns parsed keys into findings. Pure functions, no I/O.
//
// Severity model:
//   high      Weak against attacks that exist today (DSA, RSA below 2048 bits).
//   moderate  Not broken today, but a large future quantum computer running
//             Shor's algorithm could recover the private key. This covers every
//             RSA, ECDSA and Ed25519 key, because GitHub accepts no
//             post-quantum SSH key type yet.
//   info      Context that needs no immediate action.
//   none      Nothing to assess (no public keys found).

import type { ParsedKey } from "./ssh/parse";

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
}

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

export function assessKey(key: ParsedKey): KeyAssessment {
  const algorithm = algorithmName(key);
  const bits = key.bits ?? 0;

  if (key.family === "dsa") {
    return { severity: "high", algorithm, summary: "DSA is deprecated and weak against attacks that exist today." };
  }
  if (key.family === "rsa" && bits < 2048) {
    return { severity: "high", algorithm, summary: "RSA below 2048 bits is weak against attacks that exist today." };
  }
  if (key.family === "rsa" && bits < 3072) {
    return {
      severity: "moderate",
      algorithm,
      summary: "Quantum-vulnerable. Also below GitHub's 3072-bit minimum for newly uploaded RSA keys.",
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

/** `unreadable` is the number of keys GitHub listed that could not be parsed. */
export function buildReport(keys: ParsedKey[], unreadable = 0): Report {
  const assessed = keys.map((k) => ({ key: k, ...assessKey(k) }));
  const algorithms: Record<string, number> = {};
  for (const a of assessed) algorithms[a.algorithm] = (algorithms[a.algorithm] ?? 0) + 1;

  const count = (pred: (a: (typeof assessed)[number]) => boolean) => assessed.filter(pred).length;
  const bits = (k: ParsedKey) => k.bits ?? 0;

  const dsa = count((a) => a.key.family === "dsa");
  const weakRsa = count((a) => a.key.family === "rsa" && bits(a.key) < 2048);
  const midRsa = count((a) => a.key.family === "rsa" && bits(a.key) >= 2048 && bits(a.key) < 3072);
  const quantum = count((a) => a.key.family !== "unknown");
  const unknown = count((a) => a.key.family === "unknown");
  const hardware = count((a) => a.key.hardwareBacked);

  const findings: Finding[] = [];
  const recommendations: string[] = [];

  if (keys.length === 0 && unreadable > 0) {
    findings.push({
      severity: "info",
      title: "Keys found, but they could not be read",
      detail:
        "GitHub lists public SSH keys for this account, but none of them could be parsed, so we could not assess them. Check them manually with `ssh-keygen -lf`.",
      count: unreadable,
    });
    return { overall: "info", keyCount: 0, algorithms, findings, recommendations };
  }

  if (keys.length === 0) {
    findings.push({
      severity: "none",
      title: "No public SSH keys found",
      detail:
        "This account lists no public SSH keys, so there is nothing to assess here. This does not make the account quantum-safe. We only look at public SSH keys.",
      count: 0,
    });
    recommendations.push(
      "If you use SSH with GitHub from another account or through a deploy key, check those keys too.",
    );
    return { overall: "none", keyCount: 0, algorithms, findings, recommendations };
  }

  if (dsa > 0) {
    findings.push({
      severity: "high",
      title: "DSA keys found",
      detail: "DSA keys are deprecated and weak today. Recent versions of OpenSSH no longer support them.",
      count: dsa,
    });
  }
  if (weakRsa > 0) {
    findings.push({
      severity: "high",
      title: "RSA keys below 2048 bits",
      detail: "These keys are too short to be safe against attacks that exist today, before any quantum computer.",
      count: weakRsa,
    });
  }
  if (dsa + weakRsa > 0) {
    recommendations.push(
      "Replace the High-severity keys now. Generate a new key with `ssh-keygen -t ed25519`, add it to GitHub, then delete the old key.",
    );
  }

  if (quantum > 0) findings.push({
    severity: "moderate",
    title: "Keys that a future quantum computer could break",
    detail:
      "RSA, ECDSA and Ed25519 are all based on problems that Shor's algorithm solves on a large quantum computer. No such computer exists today. If one is built, an attacker could compute your private key from this public key and sign in as you while the key is still on your account.",
    count: quantum,
  });

  if (midRsa > 0) {
    findings.push({
      severity: "moderate",
      title: "RSA keys between 2048 and 3071 bits",
      detail:
        "These keys still work and are not known to be broken. Since October 14, 2026, GitHub requires new RSA keys to be at least 3072 bits. A longer RSA key only adds protection against classical attacks, not against quantum attacks.",
      count: midRsa,
    });
    recommendations.push(
      "Plan to replace RSA keys below 3072 bits. Ed25519 is a good choice: it is short, fast and strong against classical attacks (it is not quantum-safe).",
    );
  }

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
        "These keys live on a FIDO security key, which protects the private key from theft. This is good practice, but the algorithm is still quantum-vulnerable.",
      count: hardware,
    });
  }

  findings.push({
    severity: "info",
    title: "Post-quantum SSH keys are not available on GitHub yet",
    detail:
      "As of November 2026, GitHub does not accept any post-quantum SSH key type, so every key it can show is quantum-vulnerable. GitHub already protects the SSH connection itself with post-quantum hybrid key exchange (`sntrup761x25519-sha512` and `mlkem768x25519-sha256`) on github.com.",
    count: 0,
  });

  recommendations.push(
    "Delete keys you no longer use in GitHub → Settings → SSH and GPG keys. Fewer keys means fewer targets.",
    "Keep OpenSSH up to date. Recent versions use post-quantum key exchange with GitHub automatically, which protects recorded sessions from later decryption.",
    "Rotate your keys regularly, and switch to a post-quantum key type when GitHub supports one.",
    "Follow expert sources such as the Cryptography Incident Review Group (cirg.org) for verified news on cryptanalysis.",
  );

  const overall = findings.reduce<Severity>((acc, f) => worst(acc, f.severity), "info");
  return { overall, keyCount: keys.length, algorithms, findings, recommendations };
}
