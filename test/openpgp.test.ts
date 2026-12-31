import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { assessPgpKey, buildPgpReport, dearmor, parsePgpKeys, pgpKeyLabel, type PgpKey } from "../src/lib/openpgp";

// Keys generated with GnuPG 2.5.22; expected.json is GnuPG's own --with-colons reading of them.
const dir = join(import.meta.dirname, "fixtures", "pgp");
const expected: Record<string, { primary: boolean; algorithm: number; bits: number; keyId: string; curve: string | null }[]> = JSON.parse(
  readFileSync(join(dir, "expected.json"), "utf8"),
);
const read = (f: string) => readFileSync(join(dir, f), "utf8");
const parse = (f: string) => parsePgpKeys(read(f));

describe("parsePgpKeys matches GnuPG", () => {
  const files = readdirSync(dir).filter((f) => f.endsWith(".asc"));
  it.each(files)("%s", async (f) => {
    const keys = await parse(f);
    expect(keys.map((k) => [k.primary, k.algorithm, k.keyId])).toEqual(expected[f].map((e) => [e.primary, e.algorithm, e.keyId]));
    keys.forEach((k, i) => {
      if (k.bits !== null) expect(k.bits).toBe(expected[f][i].bits);
    });
  });

  it("reads curves and labels keys", async () => {
    expect((await parse("nistp256.asc")).map(pgpKeyLabel)).toEqual(["ECDSA NIST P-256", "ECDH NIST P-256"]);
    expect((await parse("ed25519.asc")).map(pgpKeyLabel)).toEqual([
      "EdDSA (legacy format) Ed25519",
      "ECDH Curve25519",
      "ML-KEM (Kyber) composite, LibrePGP (Curve25519)",
    ]);
    expect((await parse("pqc.asc")).map((k) => k.version)).toEqual([4, 5]);
  });

  it("reads a real key from the GitHub API (web-flow)", async () => {
    const gh: { key_id: string; raw_key: string }[] = JSON.parse(read("github-web-flow.json"));
    for (const k of gh) expect((await parsePgpKeys(k.raw_key))[0].keyId).toBe(k.key_id);
  });

  it("rejects text that is not an armored key", async () => {
    await expect(parsePgpKeys("ssh-ed25519 AAAA")).rejects.toThrow();
    expect(() => dearmor("hello")).toThrow();
  });
});

describe("assessPgpKey", () => {
  const key = (algorithm: number, bits: number | null = null): PgpKey => ({ primary: true, version: 4, algorithm, bits, curve: null, keyId: "0" });

  it.each([
    [17, 2048, "high"],
    [16, 2048, "high"],
    [20, 2048, "high"],
    [2, 4096, "high"],
    [1, 1024, "high"],
    [1, 2048, "moderate"],
    [1, 4096, "moderate"],
    [22, null, "moderate"],
    [18, null, "moderate"],
    [27, null, "high"],
    [35, null, "none"],
    [30, null, "none"],
    [8, null, "none"],
    [99, null, "info"],
  ] as const)("algorithm %i (%s bits) is %s", (a, bits, sev) => expect(assessPgpKey(key(a, bits)).severity).toBe(sev));

  it("rates curves other than P-384 and P-521 High (U.S. government list)", () => {
    const ecc = (algorithm: number, curve: string | null) => assessPgpKey({ ...key(algorithm), curve }).severity;
    expect(ecc(27, null)).toBe("high");
    expect(ecc(28, null)).toBe("high");
    expect(ecc(25, null)).toBe("high");
    for (const c of ["Ed25519", "Curve25519", "NIST P-256", "brainpoolP384r1", "Curve448"]) expect(ecc(19, c), c).toBe("high");
    for (const c of ["NIST P-384", "NIST P-521"]) expect(ecc(18, c), c).toBe("moderate");
  });

  it("explains harvest-now-decrypt-later for encryption keys only", () => {
    expect(assessPgpKey(key(18)).summary).toMatch(/decrypted later/);
    expect(assessPgpKey({ ...key(19), curve: "NIST P-384" }).summary).toMatch(/forge signatures/);
    expect(assessPgpKey(key(1, 4096)).summary).toMatch(/decrypt messages sent to this key and forge its signatures/);
  });
});

describe("buildPgpReport", () => {
  it("rates a classical key with a post-quantum subkey by its weakest key", async () => {
    const r = buildPgpReport(await parse("ed25519.asc"));
    expect(r.overall).toBe("high");
    expect(r.findings.find((f) => f.title === "Post-quantum PGP keys")?.count).toBe(1);
    expect(r.findings.find((f) => f.title.startsWith("PGP keys a future"))?.detail).toMatch(/1 encryption-capable and 1 signing-only key\b/);
  });

  it("flags DSA and Elgamal as deprecated", async () => {
    const r = buildPgpReport(await parse("dsa.asc"));
    expect(r.overall).toBe("high");
    expect(r.findings.find((f) => f.title === "Deprecated PGP keys")?.count).toBe(2);
  });

  it("notes RSA below 3072 bits", async () => {
    expect(buildPgpReport(await parse("rsa2048.asc")).findings.some((f) => f.title === "RSA PGP keys below 3072 bits")).toBe(true);
    expect(buildPgpReport(await parse("rsa3072.asc")).findings.some((f) => f.title === "RSA PGP keys below 3072 bits")).toBe(false);
  });

  it("only goes green when every key is post-quantum", () => {
    const pqOnly = [35, 30].map((algorithm) => ({ primary: true, version: 6, algorithm, bits: null, curve: null, keyId: "0" }));
    expect(buildPgpReport(pqOnly).overall).toBe("none");
  });

  it("has no findings and no rating when there are no keys", () => {
    expect(buildPgpReport([])).toEqual({ overall: "none", findings: [], recommendations: [] });
    expect(buildPgpReport([], { inactive: 1 }).overall).toBe("info");
  });
});
