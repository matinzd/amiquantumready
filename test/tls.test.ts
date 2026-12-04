import { execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { toNetError } from "../src/lib/net/connect";
import { NetError } from "../src/lib/net/host";
import { assessCert, buildTlsReport, keyExchangeLabel, keyLabel, signatureLabel, type CertInfo, type TlsFacts } from "../src/lib/tls/assess";
import { describeChain } from "../src/lib/tls/cert";
import { handshakeError } from "../src/lib/tls/check";

// Real chains and handshakes captured on 2026-12-04, see fixtures/tls/README.md.
const dir = join(import.meta.dirname, "fixtures", "tls");
const pem = (file: string) =>
  readFileSync(join(dir, file), "utf8")
    .match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)!
    .map((block) => new X509Certificate(block).raw);
const chainOf = (host: string) => describeChain(pem(`${host}.pem`));
const handshakes: Record<string, Omit<TlsFacts, "certificates">> = JSON.parse(readFileSync(join(dir, "handshakes.json"), "utf8"));
const facts = (host: string, certificates = chainOf(host)): TlsFacts => ({ ...handshakes[host], certificates });

// Expected values were cross-checked with `openssl x509 -noout -text` (OpenSSL
// 4.1.0, separate from the OpenSSL 3.5 in Node.js): "Public-Key: (N bit)",
// "ASN1 OID", "Signature Algorithm", subject CN, notBefore and notAfter.
const summary = (c: CertInfo) => `${c.subject} | ${c.issuer} | ${keyLabel(c)} | ${signatureLabel(c)}`;

describe("describeChain with real chains", () => {
  it("reads an ECDSA chain with an RSA cross-signed root (cloudflare.com)", () => {
    expect(chainOf("cloudflare.com").map(summary)).toEqual([
      "cloudflare.com | WE1 | ECDSA P-256 | ECDSA with SHA-256",
      "WE1 | GTS Root R4 | ECDSA P-256 | ECDSA with SHA-384",
      "GTS Root R4 | GlobalSign Root CA | ECDSA P-384 | RSA with SHA-256",
    ]);
  });

  it("reads an RSA chain (amazon.com)", () => {
    expect(chainOf("amazon.com").map(summary)).toEqual([
      "*.peg.a2z.com | GeoTrust TLS RSA CA G1 | RSA 2048-bit | RSA with SHA-256",
      "GeoTrust TLS RSA CA G1 | DigiCert Global Root G2 | RSA 2048-bit | RSA with SHA-256",
      "DigiCert Global Root G2 | VeriSign Class 3 Public Primary Certification Authority - G5 | RSA 2048-bit | RSA with SHA-256",
    ]);
  });

  it("leaves out the self-signed root the server sends (microsoft.com)", () => {
    expect(pem("microsoft.com.pem")).toHaveLength(4);
    expect(chainOf("microsoft.com").map(summary)).toEqual([
      "microsoft.com | Microsoft TLS G2 RSA CA OCSP 04 | RSA 2048-bit | RSA with SHA-384",
      "Microsoft TLS G2 RSA CA OCSP 04 | Microsoft TLS RSA Root G2 | RSA 4096-bit | RSA with SHA-384",
      "Microsoft TLS RSA Root G2 | DigiCert Global Root G2 | RSA 4096-bit | RSA with SHA-384",
    ]);
  });

  it("keeps a self-signed leaf (self-signed.badssl.com)", () => {
    expect(chainOf("self-signed.badssl.com").map(summary)).toEqual(["*.badssl.com | *.badssl.com | RSA 2048-bit | RSA with SHA-256"]);
  });

  it("reads validity dates as ISO strings and sends only plain JSON (google.com)", () => {
    const [leaf] = chainOf("google.com");
    expect(leaf).toEqual({
      subject: "*.google.com",
      issuer: "WE2",
      keyType: "ec",
      keyBits: null,
      curve: "P-256",
      signatureOid: "1.2.840.10045.4.3.2",
      signature: "ecdsa-with-SHA256",
      validFrom: "2026-11-03T08:26:50.000Z",
      validTo: "2027-01-26T08:26:49.000Z",
    });
    expect(JSON.parse(JSON.stringify(chainOf("amazon.com")))).toEqual(chainOf("amazon.com"));
  });

  it("finds the SHA-1 intermediate (sha1-intermediate.badssl.com)", () => {
    expect(chainOf("sha1-intermediate.badssl.com").map(summary)).toEqual([
      "*.badssl.com | COMODO SSL CA | RSA 2048-bit | RSA with SHA-256",
      "COMODO SSL CA | AddTrust External CA Root | RSA 2048-bit | RSA with SHA-1",
    ]);
  });

  it.each([
    ["generated-rsa1024-sha1.pem", "RSA 1024-bit", "RSA with SHA-1", "high"],
    ["generated-ed25519.pem", "Ed25519", "Ed25519", "moderate"],
    ["generated-mldsa65.pem", "ML-DSA-65", "ML-DSA-65", "none"],
  ])("reads and rates %s", (file, key, sig, severity) => {
    const [c] = describeChain(pem(file));
    expect([keyLabel(c), signatureLabel(c), assessCert(c).severity]).toEqual([key, sig, severity]);
  });
});

describe("assessCert", () => {
  const cert = (over: Partial<CertInfo>): CertInfo => ({
    subject: "a",
    issuer: "b",
    keyType: "ec",
    keyBits: null,
    curve: "P-256",
    signatureOid: "1.2.840.10045.4.3.2",
    signature: null,
    validFrom: "",
    validTo: "",
    ...over,
  });

  it.each([
    ["RSA 1024", { keyType: "rsa", keyBits: 1024, signatureOid: "1.2.840.113549.1.1.11" }],
    ["RSA with MD5", { keyType: "rsa", keyBits: 2048, signatureOid: "1.2.840.113549.1.1.4" }],
    ["RSA with SHA-1", { keyType: "rsa", keyBits: 2048, signatureOid: "1.2.840.113549.1.1.5" }],
    ["ECDSA with SHA-1", { signatureOid: "1.2.840.10045.4.1" }],
    ["DSA", { keyType: "dsa", signatureOid: "1.2.840.113549.1.1.11" }],
  ])("rates %s as high", (_, over) => expect(assessCert(cert(over)).severity).toBe("high"));

  it.each([
    ["ECDSA P-384", { curve: "P-384", signatureOid: "1.2.840.10045.4.3.3" }],
    ["RSA 2048 with RSA-PSS", { keyType: "rsa", keyBits: 2048, signatureOid: "1.2.840.113549.1.1.10" }],
    ["Ed448", { keyType: "ed448", signatureOid: "1.3.101.113" }],
    ["ML-DSA key signed with ECDSA", { keyType: "ml-dsa-65", signatureOid: "1.2.840.10045.4.3.2" }],
  ])("rates %s as moderate", (_, over) => expect(assessCert(cert(over)).severity).toBe("moderate"));

  it.each([
    ["an unknown key type", { keyType: "unknown" }],
    ["an unknown signature OID", { signatureOid: "1.2.3.4" }],
  ])("rates %s as informational", (_, over) => expect(assessCert(cert(over)).severity).toBe("info"));

  it("shows OpenSSL's name, then the OID, for unknown signatures", () => {
    expect(signatureLabel(cert({ signatureOid: "1.2.3.4", signature: "foo" }))).toBe("foo");
    expect(signatureLabel(cert({ signatureOid: "1.2.3.4" }))).toBe("1.2.3.4");
  });
});

describe("buildTlsReport with real handshakes", () => {
  const titles = (f: TlsFacts) => buildTlsReport(f).findings.map((x) => `${x.severity}: ${x.title}`);

  it("credits post-quantum key exchange, but still rates the certificates (cloudflare.com)", () => {
    const r = buildTlsReport(facts("cloudflare.com"));
    expect(r.keyExchange).toBe("pq");
    expect(r.overall).toBe("moderate");
    expect(titles(facts("cloudflare.com"))).toEqual(["none: Post-quantum key exchange", "moderate: Certificates a future quantum computer could forge"]);
    expect(r.findings[1].count).toBe(3);
    expect(r.recommendations.join(" ")).not.toContain("X25519MLKEM768");
  });

  it("rates classical key exchange as moderate and recommends X25519MLKEM768 (amazon.com)", () => {
    const r = buildTlsReport(facts("amazon.com"));
    expect(r.keyExchange).toBe("classical");
    expect(r.overall).toBe("moderate");
    expect(r.findings[0]).toMatchObject({ severity: "moderate", title: "No post-quantum key exchange" });
    expect(r.findings[0].detail).toContain("`X25519`");
    expect(r.findings[0].detail).toContain("harvest now, decrypt later");
    expect(r.recommendations[0]).toContain("`X25519MLKEM768`");
  });

  it("rates a SHA-1 intermediate as high, with TLS 1.2 and trust as context (sha1-intermediate.badssl.com)", () => {
    const r = buildTlsReport(facts("sha1-intermediate.badssl.com"));
    expect(r.overall).toBe("high");
    expect(titles(facts("sha1-intermediate.badssl.com"))).toEqual([
      "moderate: No post-quantum key exchange",
      "info: TLS 1.3 not used",
      "info: Certificate not trusted",
      "high: Certificates signed with SHA-1 or MD5",
      "moderate: Certificates a future quantum computer could forge",
    ]);
    expect(r.findings[2].detail).toContain("expired");
    expect(r.recommendations[0]).toContain("TLS 1.3");
  });

  it("explains a self-signed certificate (self-signed.badssl.com)", () => {
    const r = buildTlsReport(facts("self-signed.badssl.com"));
    expect(r.findings.find((x) => x.title === "Certificate not trusted")?.detail).toContain("self-signed");
    expect(r.overall).toBe("moderate");
  });

  it("treats RSA key transport as classical, without forward secrecy (static-rsa.badssl.com)", () => {
    const r = buildTlsReport(facts("static-rsa.badssl.com", []));
    expect(r.keyExchange).toBe("classical");
    expect(r.findings[0].detail).toContain("no forward secrecy");
  });

  it("names finite-field Diffie-Hellman by its size and rates it classical (dh2048.badssl.com)", () => {
    const f = facts("dh2048.badssl.com", []);
    expect(keyExchangeLabel(f)).toBe("DHE 2048-bit");
    expect(buildTlsReport(f).keyExchange).toBe("classical");
  });

  it("rates an unknown key exchange as informational, never as classical", () => {
    const r = buildTlsReport({ ...facts("cloudflare.com", []), group: null, groupType: null });
    expect(r.keyExchange).toBe("unknown");
    expect(r.overall).toBe("info");
    expect(r.recommendations.join(" ")).not.toContain("X25519MLKEM768");
  });

  it("rates a post-quantum site with post-quantum certificates as no findings", () => {
    const r = buildTlsReport(facts("cloudflare.com", describeChain(pem("generated-mldsa65.pem"))));
    expect(r.overall).toBe("none");
  });

  it("never calls a site quantum-safe", () => {
    for (const host of Object.keys(handshakes)) {
      const text = JSON.stringify(buildTlsReport(facts(host, host.match(/static-rsa|dh2048/) ? [] : chainOf(host))));
      expect(text).not.toMatch(/quantum[- ]safe/i);
    }
  });
});

describe("handshakeError", () => {
  const wrapped = (code: string) => toNetError(Object.assign(new Error("x"), { code }));

  it.each([
    ["ERR_SSL_UNSUPPORTED_PROTOCOL", "TLS 1.1 or older"],
    ["ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION", "TLS 1.1 or older"],
    ["ERR_SSL_DH_KEY_TOO_SMALL", "below 2048 bits"],
    ["ERR_SSL_WRONG_VERSION_NUMBER", "did not answer with TLS"],
    ["ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE", "handshake failed"],
  ])("explains %s", (code, text) => {
    const e = handshakeError(wrapped(code)) as NetError;
    expect(e.kind).toBe("network");
    expect(e.message).toContain(text);
  });

  it("passes other errors through", () => {
    const e = new NetError("timeout", "The server did not answer in time.");
    expect(handshakeError(e)).toBe(e);
    expect((handshakeError(wrapped("ECONNREFUSED")) as NetError).kind).toBe("refused");
  });
});

// Local servers check what Node.js's default client settings do, which
// checkTls relies on: it offers X25519MLKEM768, and refuses TLS 1.1.
describe("Node.js default TLS client", () => {
  let tmp: string;
  let key: Buffer;
  let cert: Buffer;

  beforeAll(() => {
    tmp = mkdtempSync(join(tmpdir(), "tls-test-"));
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", join(tmp, "key.pem"), "-out", join(tmp, "cert.pem"), "-days", "1", "-subj", "/CN=localhost"], { stdio: "ignore" });
    key = readFileSync(join(tmp, "key.pem"));
    cert = readFileSync(join(tmp, "cert.pem"));
  });
  afterAll(() => rmSync(tmp, { recursive: true, force: true }));

  async function handshake(server: tls.TlsOptions, client: tls.ConnectionOptions = {}) {
    const srv = tls.createServer({ key, cert, ...server }, (s) => s.end());
    srv.on("tlsClientError", () => {});
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const port = (srv.address() as AddressInfo).port;
    try {
      type Info = { name?: string; type?: string; size?: number; protocol: string | null; authorizationError?: unknown };
      return await new Promise<Info>((resolve, reject) => {
        const s = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false, ...client }, () => {
          resolve({ ...(s.getEphemeralKeyInfo() as object), protocol: s.getProtocol(), authorizationError: s.authorizationError });
          s.destroy();
        });
        s.on("error", reject);
      });
    } finally {
      srv.close();
    }
  }

  it("offers X25519MLKEM768", async () => {
    expect(await handshake({ ecdhCurve: "X25519MLKEM768" })).toMatchObject({ name: "X25519MLKEM768", type: "TLSGroup", protocol: "TLSv1.3" });
  });

  it("reports a classical group as ECDH", async () => {
    expect(await handshake({ ecdhCurve: "X25519" })).toMatchObject({ name: "X25519", type: "ECDH" });
  });

  it("reports finite-field Diffie-Hellman as DH with a size and no name", async () => {
    const info = await handshake({ ecdhCurve: "ffdhe2048" });
    expect(info).toMatchObject({ type: "DH", size: 2048 });
    expect(info.name).toBeUndefined();
  });

  it("reports a certificate for another name as ERR_TLS_CERT_ALTNAME_INVALID", async () => {
    expect(await handshake({}, { servername: "example.com", ca: cert })).toMatchObject({ authorizationError: "ERR_TLS_CERT_ALTNAME_INVALID" });
  });

  it("reports an RSA-1024 leaf as UNSPECIFIED, and the report names the reason", async () => {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:1024", "-nodes", "-keyout", join(tmp, "rsa1024-key.pem"), "-out", join(tmp, "rsa1024.pem"), "-days", "1", "-subj", "/CN=localhost"], { stdio: "ignore" });
    const weak = readFileSync(join(tmp, "rsa1024.pem"));
    const info = await handshake(
      { key: readFileSync(join(tmp, "rsa1024-key.pem")), cert: weak, ciphers: "DEFAULT@SECLEVEL=0" },
      { servername: "localhost", ca: weak },
    );
    expect(info.authorizationError).toBe("UNSPECIFIED");
    const report = buildTlsReport({ ...facts("amazon.com"), authorized: false, authorizationError: "UNSPECIFIED" });
    const trust = report.findings.find((f) => f.title === "Certificate not trusted")!;
    expect(trust.detail).toMatch(/reject as too weak/);
    expect(trust.detail).not.toMatch(/UNSPECIFIED/);
  });

  it("refuses TLS 1.1, and handshakeError explains it", async () => {
    const error = await handshake({ minVersion: "TLSv1", maxVersion: "TLSv1.1", ciphers: "DEFAULT@SECLEVEL=0" }).catch((e) => e);
    expect((handshakeError(toNetError(error)) as NetError).message).toContain("TLS 1.1 or older");
  });
});
