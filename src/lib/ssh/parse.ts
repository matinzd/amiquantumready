// Parses OpenSSH public key lines ("<type> <base64> [comment]").
// Only public data is read. No private key material is ever handled.

export type KeyFamily = "rsa" | "dsa" | "ecdsa" | "ed25519" | "unknown";

export interface ParsedKey {
  /** Key type string, e.g. "ssh-rsa" or "sk-ssh-ed25519@openssh.com". */
  type: string;
  family: KeyFamily;
  /** Key size in bits (RSA/DSA modulus size, curve size for EC keys). */
  bits: number | null;
  /** Curve name for ECDSA keys, e.g. "nistp256". */
  curve: string | null;
  /** True for FIDO/U2F security key types ("sk-..."). */
  hardwareBacked: boolean;
  /** Decoded key blob, used for the fingerprint. */
  blob: Uint8Array;
}

class Reader {
  private offset = 0;
  constructor(private readonly bytes: Uint8Array) {}

  field(): Uint8Array {
    const b = this.bytes;
    const o = this.offset;
    if (o + 4 > b.length) throw new Error("Truncated key data");
    const len = ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
    if (o + 4 + len > b.length) throw new Error("Truncated key data");
    this.offset = o + 4 + len;
    return b.subarray(o + 4, o + 4 + len);
  }

  string(): string {
    return new TextDecoder().decode(this.field());
  }
}

/** Bit length of an unsigned big-endian integer (SSH mpint). */
export function bitLength(mpint: Uint8Array): number {
  let i = 0;
  while (i < mpint.length && mpint[i] === 0) i++;
  if (i === mpint.length) return 0;
  return (mpint.length - i - 1) * 8 + (32 - Math.clz32(mpint[i]));
}

const CURVE_BITS: Record<string, number> = { nistp256: 256, nistp384: 384, nistp521: 521 };

export function parseSshPublicKey(line: string): ParsedKey {
  const [type, data] = line.trim().split(/\s+/);
  if (!type || !data) throw new Error("Not an SSH public key");

  let blob: Uint8Array;
  try {
    blob = Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
  } catch {
    throw new Error("Invalid base64 key data");
  }

  const r = new Reader(blob);
  const innerType = r.string();
  if (innerType !== type) throw new Error("Key type does not match key data");

  const hardwareBacked = type.startsWith("sk-");
  const base: ParsedKey = { type, family: "unknown", bits: null, curve: null, hardwareBacked, blob };

  if (type === "ssh-rsa") {
    r.field(); // public exponent e
    return { ...base, family: "rsa", bits: bitLength(r.field()) };
  }
  if (type === "ssh-dss") {
    return { ...base, family: "dsa", bits: bitLength(r.field()) }; // prime p
  }
  if (type.startsWith("ecdsa-sha2-") || type.startsWith("sk-ecdsa-sha2-")) {
    const curve = r.string();
    return { ...base, family: "ecdsa", curve, bits: CURVE_BITS[curve] ?? null };
  }
  if (type === "ssh-ed25519" || type === "sk-ssh-ed25519@openssh.com") {
    return { ...base, family: "ed25519", bits: 256 };
  }
  return base;
}

/** SHA-256 fingerprint in the same format as `ssh-keygen -lf`. */
export async function fingerprint(blob: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", blob as BufferSource));
  return "SHA256:" + btoa(String.fromCharCode(...digest)).replace(/=+$/, "");
}
