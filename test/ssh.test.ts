import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildReport, assessKey } from "../src/lib/assess";
import { isValidUsername } from "../src/lib/github";
import { GITHUB, GITLAB } from "../src/lib/platforms";
import { bitLength, fingerprint, parseSshPublicKey } from "../src/lib/ssh/parse";

const dir = join(import.meta.dirname, "fixtures");
const expected: Record<string, { bits: number; fingerprint: string }> = JSON.parse(
  readFileSync(join(dir, "expected.json"), "utf8"),
);
const fixture = (name: string) => readFileSync(join(dir, name), "utf8");

// Builds an SSH wire-format key line from string/byte fields, for types
// that ssh-keygen can no longer generate (DSA) or needs hardware for (sk-*).
function keyLine(...fields: (string | Uint8Array)[]): string {
  const parts = fields.map((f) => (typeof f === "string" ? new TextEncoder().encode(f) : f));
  const out: number[] = [];
  for (const p of parts) out.push((p.length >>> 24) & 255, (p.length >>> 16) & 255, (p.length >>> 8) & 255, p.length & 255, ...p);
  return `${fields[0]} ${btoa(String.fromCharCode(...out))}`;
}
const mpint = (bits: number) => new Uint8Array([0, ...new Uint8Array(bits / 8).fill(0xff)]);

describe("parseSshPublicKey with ssh-keygen fixtures", () => {
  const files = readdirSync(dir).filter((f) => f.endsWith(".pub"));
  it.each(files)("%s matches ssh-keygen -lf", async (file) => {
    const key = parseSshPublicKey(fixture(file));
    expect(key.bits).toBe(expected[file].bits);
    expect(await fingerprint(key.blob)).toBe(expected[file].fingerprint);
  });

  it("identifies families and curves", () => {
    expect(parseSshPublicKey(fixture("rsa-2048.pub")).family).toBe("rsa");
    expect(parseSshPublicKey(fixture("ed25519-256.pub")).family).toBe("ed25519");
    const ec = parseSshPublicKey(fixture("ecdsa-384.pub"));
    expect([ec.family, ec.curve]).toEqual(["ecdsa", "nistp384"]);
  });
});

describe("parseSshPublicKey with synthetic keys", () => {
  it("parses DSA", () => {
    const k = parseSshPublicKey(keyLine("ssh-dss", mpint(1024), mpint(160), mpint(1024), mpint(1024)));
    expect([k.family, k.bits]).toEqual(["dsa", 1024]);
  });

  it("parses hardware-backed keys", () => {
    const ed = parseSshPublicKey(keyLine("sk-ssh-ed25519@openssh.com", new Uint8Array(32), "ssh:"));
    expect([ed.family, ed.hardwareBacked]).toEqual(["ed25519", true]);
    const ec = parseSshPublicKey(keyLine("sk-ecdsa-sha2-nistp256@openssh.com", "nistp256", new Uint8Array(65), "ssh:"));
    expect([ec.family, ec.bits, ec.hardwareBacked]).toEqual(["ecdsa", 256, true]);
  });

  it("keeps unknown types without crashing", () => {
    const k = parseSshPublicKey(keyLine("ssh-mldsa65", new Uint8Array(10)));
    expect(k.family).toBe("unknown");
  });

  it("rejects malformed input", () => {
    expect(() => parseSshPublicKey("garbage")).toThrow();
    expect(() => parseSshPublicKey("ssh-rsa !!!notbase64")).toThrow();
    expect(() => parseSshPublicKey(keyLine("ssh-ed25519").replace("ssh-ed25519 ", "ssh-rsa "))).toThrow();
    expect(() => parseSshPublicKey("ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB")).toThrow(/Truncated/);
  });

  it("computes bit length ignoring leading zeros", () => {
    expect(bitLength(new Uint8Array([0, 0x80, 0]))).toBe(16);
    expect(bitLength(new Uint8Array([0x01]))).toBe(1);
    expect(bitLength(new Uint8Array([0]))).toBe(0);
  });
});

describe("assessment", () => {
  const p = (f: string) => parseSshPublicKey(fixture(f));

  it("rates keys by severity", () => {
    expect(assessKey(p("rsa-1024.pub"), GITHUB).severity).toBe("high");
    expect(assessKey(p("rsa-2048.pub"), GITHUB).severity).toBe("moderate");
    expect(assessKey(p("rsa-4096.pub"), GITHUB).severity).toBe("moderate");
    expect(assessKey(p("ecdsa-384.pub"), GITHUB).severity).toBe("moderate");
    expect(assessKey(p("ecdsa-521.pub"), GITHUB).severity).toBe("moderate");
  });

  it("rates Ed25519 and ECDSA P-256 keys High, citing the U.S. government statement", () => {
    for (const f of ["ed25519-256.pub", "ecdsa-256.pub"]) {
      const a = assessKey(p(f), GITHUB);
      expect(a.severity, f).toBe("high");
      expect(a.summary).toMatch(/U\.S\. government on December 30, 2026\. Not broken today\./);
    }
    const r = buildReport([p("ed25519-256.pub"), p("ecdsa-256.pub"), p("ecdsa-384.pub")], GITHUB);
    expect(r.overall).toBe("high");
    const f = r.findings.find((x) => x.title === "Keys the U.S. government says to replace quickly")!;
    expect(f.count).toBe(2);
    expect(f.detail).toMatch(/not say these curves are broken/);
    expect(r.recommendations.join(" ")).toMatch(/ssh-keygen -t ecdsa -b 384/);
    expect(r.recommendations.join(" ")).not.toMatch(/-t ed25519/);
  });

  it("never rates a recognized key as safe", () => {
    for (const f of readdirSync(dir).filter((f) => f.endsWith(".pub"))) {
      expect(["high", "moderate"]).toContain(assessKey(p(f), GITHUB).severity);
    }
  });

  it("reports no findings only when there are no keys", () => {
    const empty = buildReport([], GITHUB);
    expect(empty.overall).toBe("none");
    expect(empty.findings[0].detail).toMatch(/does not make the account quantum-safe/);
    expect(buildReport([p("rsa-4096.pub")], GITHUB).overall).toBe("moderate");
  });

  it("uses the worst finding as overall and counts algorithms", () => {
    const r = buildReport([p("rsa-1024.pub"), p("ed25519-256.pub"), p("ed25519-256.pub")], GITHUB);
    expect(r.overall).toBe("high");
    expect(r.keyCount).toBe(3);
    expect(r.algorithms).toEqual({ "RSA 1024-bit": 1, Ed25519: 2 });
  });

  it("does not claim quantum-vulnerable keys when only unknown types exist", () => {
    const r = buildReport([parseSshPublicKey(keyLine("ssh-mldsa65", new Uint8Array(10)))], GITHUB);
    expect(r.overall).toBe("info");
    expect(r.findings.some((f) => f.severity === "moderate")).toBe(false);
  });

  it("reports unreadable keys instead of 'no keys'", () => {
    const r = buildReport([], GITHUB, { unreadable: 2 });
    expect(r.overall).toBe("info");
    expect(r.findings[0].title).toMatch(/could not be read/);
    expect(r.findings.some((f) => f.title === "No public SSH keys found")).toBe(false);
  });

  it("only states GitHub facts in GitHub reports", () => {
    const r = buildReport([p("rsa-2048.pub")], GITLAB);
    const text = JSON.stringify(r);
    expect(text).not.toMatch(/GitHub|3072|sntrup/);
    expect(text).toMatch(/mlkem768x25519-sha256/);
    expect(assessKey(p("rsa-2048.pub"), GITLAB).summary).not.toMatch(/3072/);
  });

  it("reports expired keys without rating them", () => {
    const r = buildReport([p("rsa-4096.pub")], GITLAB, { expired: 1 });
    expect(r.overall).toBe("moderate");
    expect(r.keyCount).toBe(1);
    expect(r.findings.find((f) => f.title === "Expired keys")?.count).toBe(1);
    const only = buildReport([], GITLAB, { expired: 2 });
    expect(only.overall).toBe("info");
    expect(only.findings.some((f) => f.title === "No public SSH keys found")).toBe(false);
  });

  it("flags RSA below GitHub's 3072-bit minimum", () => {
    const r = buildReport([p("rsa-2048.pub")], GITHUB);
    expect(r.findings.some((f) => f.title.includes("2048 and 3071"))).toBe(true);
    expect(buildReport([p("rsa-3072.pub")], GITHUB).findings.some((f) => f.title.includes("2048 and 3071"))).toBe(false);
  });
});

describe("isValidUsername", () => {
  it.each(["octocat", "a", "a-b", "A1-b2", "x".repeat(39)])("accepts %s", (u) => expect(isValidUsername(u)).toBe(true));
  it.each(["", "-a", "a-", "a--b", "a b", "a/b", "../x", "x".repeat(40)])("rejects %s", (u) =>
    expect(isValidUsername(u)).toBe(false),
  );
});
