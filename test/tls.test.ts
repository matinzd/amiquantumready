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
import {
  assessCert,
  buildTlsReport,
  chromeP256,
  EXPIRES_SOON_DAYS,
  keyExchangeLabel,
  keyLabel,
  signatureLabel,
  validity,
  type CertInfo,
  type ChainFacts,
  type TlsFacts,
} from "../src/lib/tls/assess";
import { buildChain, trustStore } from "../src/lib/tls/cert";
import { handshakeError } from "../src/lib/tls/check";

// Real chains and handshakes captured on 2026-12-04, see fixtures/tls/README.md.
// roots.pem holds the trust store roots these chains need, copied from the
// store in Node.js 24.22.1, so the tests do not depend on the Node.js version.
const dir = join(import.meta.dirname, "fixtures", "tls");
const x509s = (file: string) =>
  readFileSync(join(dir, file), "utf8")
    .match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)!
    .map((block) => new X509Certificate(block));
const pem = (file: string) => x509s(file).map((x) => x.raw);
const roots = x509s("roots.pem");
const chainFile = (file: string) => buildChain(pem(file), roots);
const chainOf = (host: string) => chainFile(`${host}.pem`);
type Handshake = Omit<TlsFacts, keyof ChainFacts>;
const handshakes: Record<string, Handshake> = JSON.parse(readFileSync(join(dir, "handshakes.json"), "utf8"));
const noChain: ChainFacts = { certificates: [], rootFound: false, unused: [] };
const facts = (host: string, chain: ChainFacts = chainOf(host)): TlsFacts => ({ ...handshakes[host], ...chain });

// Expected values were cross-checked with `openssl x509 -noout -text` (OpenSSL
// 4.1.0, separate from the OpenSSL 3.5 in Node.js): "Public-Key: (N bit)",
// "ASN1 OID", "Signature Algorithm", subject CN, notBefore and notAfter. The
// paths match `openssl verify -show_chain -CAfile <Node.js store> -untrusted
// <sent intermediates> <leaf>` for every host that validates.
const summary = (c: CertInfo) => `${c.role}: ${c.subject} | ${c.issuer} | ${keyLabel(c)} | ${signatureLabel(c)} | ${c.source}`;

describe("buildChain with real chains", () => {
  it("ends at the store's root and lists the cross-signed copy as unused (cloudflare.com)", () => {
    const chain = chainOf("cloudflare.com");
    expect(chain.certificates.map(summary)).toEqual([
      "server: cloudflare.com | WE1 | ECDSA P-256 | ECDSA with SHA-256 | sent",
      "intermediate: WE1 | GTS Root R4 | ECDSA P-256 | ECDSA with SHA-384 | sent",
      "root: GTS Root R4 | GTS Root R4 | ECDSA P-384 | ECDSA with SHA-384 | trust-store",
    ]);
    expect(chain.rootFound).toBe(true);
    expect(chain.unused).toEqual([{ subject: "GTS Root R4", issuer: "GlobalSign Root CA" }]);
  });

  it.each([
    ["google.com", "GTS Root R4", "GTS Root R4"],
    ["amazon.com", "DigiCert Global Root G2", "DigiCert Global Root G2"],
    ["github.com", "Sectigo Public Server Authentication Root E46", "Sectigo Public Server Authentication Root E46"],
  ])("takes the root of %s from the trust store", (host, root, unused) => {
    const chain = chainOf(host);
    expect(chain.certificates.at(-1)).toMatchObject({ role: "root", subject: root, source: "trust-store", inTrustStore: true });
    expect(chain.unused.map((u) => u.subject)).toEqual([unused]);
  });

  it("reads an RSA chain (amazon.com)", () => {
    expect(chainOf("amazon.com").certificates.map(summary)).toEqual([
      "server: *.peg.a2z.com | GeoTrust TLS RSA CA G1 | RSA 2048-bit | RSA with SHA-256 | sent",
      "intermediate: GeoTrust TLS RSA CA G1 | DigiCert Global Root G2 | RSA 2048-bit | RSA with SHA-256 | sent",
      "root: DigiCert Global Root G2 | DigiCert Global Root G2 | RSA 2048-bit | RSA with SHA-256 | trust-store",
    ]);
  });

  it("marks a root the server sent, which is also in the store (microsoft.com)", () => {
    const chain = chainOf("microsoft.com");
    expect(chain.certificates.map(summary)).toEqual([
      "server: microsoft.com | Microsoft TLS G2 RSA CA OCSP 04 | RSA 2048-bit | RSA with SHA-384 | sent",
      "intermediate: Microsoft TLS G2 RSA CA OCSP 04 | Microsoft TLS RSA Root G2 | RSA 4096-bit | RSA with SHA-384 | sent",
      "intermediate: Microsoft TLS RSA Root G2 | DigiCert Global Root G2 | RSA 4096-bit | RSA with SHA-384 | sent",
      "root: DigiCert Global Root G2 | DigiCert Global Root G2 | RSA 2048-bit | RSA with SHA-256 | sent",
    ]);
    expect(chain.certificates[3].inTrustStore).toBe(true);
    expect(chain.unused).toEqual([]);
  });

  it("marks a root the server sent that is not in the store (untrusted-root.badssl.com)", () => {
    expect(chainOf("untrusted-root.badssl.com").certificates.at(-1)).toMatchObject({
      role: "root",
      subject: "BadSSL Untrusted Root Certificate Authority",
      source: "sent",
      inTrustStore: false,
    });
  });

  it("reports no root when the store lacks it (sha1-intermediate.badssl.com)", () => {
    const chain = chainOf("sha1-intermediate.badssl.com");
    expect(chain.rootFound).toBe(false);
    expect(chain.certificates.map(summary)).toEqual([
      "server: *.badssl.com | COMODO SSL CA | RSA 2048-bit | RSA with SHA-256 | sent",
      "intermediate: COMODO SSL CA | AddTrust External CA Root | RSA 2048-bit | RSA with SHA-1 | sent",
    ]);
  });

  it("keeps a self-signed leaf as the server certificate (self-signed.badssl.com)", () => {
    const chain = chainOf("self-signed.badssl.com");
    expect(chain.rootFound).toBe(true);
    expect(chain.certificates.map(summary)).toEqual(["server: *.badssl.com | *.badssl.com | RSA 2048-bit | RSA with SHA-256 | sent"]);
  });

  it("reads a SHA-1 self-signed root from the store, and a leaf without a CN (www.accv.es)", () => {
    const chain = chainOf("www.accv.es");
    expect(chain.certificates.map(summary)).toEqual([
      "server: www.accv.es | ACCV RSA1 TLS | RSA 3072-bit | RSA with SHA-256 | sent",
      "intermediate: ACCV RSA1 TLS | ACCV ROOT RSA TLS 2024 | RSA 4096-bit | RSA with SHA-512 | sent",
      "intermediate: ACCV ROOT RSA TLS 2024 | ACCVRAIZ1 | RSA 4096-bit | RSA with SHA-512 | sent",
      "root: ACCVRAIZ1 | ACCVRAIZ1 | RSA 4096-bit | RSA with SHA-1 | trust-store",
    ]);
    const root = chain.certificates[3];
    expect(assessCert(root).severity).toBe("moderate");
    expect(buildTlsReport(facts("www.accv.es")).findings.map((f) => f.title)).not.toContain("Certificates signed with SHA-1 or MD5");
  });

  it("returns only plain JSON with ISO dates (google.com)", () => {
    const [leaf] = chainOf("google.com").certificates;
    expect(leaf).toEqual({
      role: "server",
      subject: "*.google.com",
      issuer: "WE2",
      keyType: "ec",
      keyBits: null,
      curve: "P-256",
      signatureOid: "1.2.840.10045.4.3.2",
      signature: "ecdsa-with-SHA256",
      validFrom: "2026-11-03T08:26:50.000Z",
      validTo: "2027-01-26T08:26:49.000Z",
      source: "sent",
      inTrustStore: false,
    });
    expect(JSON.parse(JSON.stringify(chainOf("amazon.com")))).toEqual(chainOf("amazon.com"));
  });

  it("stops on a server that sends the same certificate many times", () => {
    const leaf = pem("amazon.com.pem")[0];
    const chain = buildChain(Array(50).fill(leaf), roots);
    expect(chain.certificates).toHaveLength(1);
    expect(chain.rootFound).toBe(false);
  });

  it("finds the roots it needs in the real Node.js trust store", () => {
    const store = trustStore();
    for (const root of roots) expect(store.some((x) => x.fingerprint256 === root.fingerprint256)).toBe(true);
  });

  it.each([
    ["generated-rsa1024-sha1.pem", "RSA 1024-bit", "RSA with SHA-1", "high"],
    ["generated-ed25519.pem", "Ed25519", "Ed25519", "high"],
    ["generated-mldsa65.pem", "ML-DSA-65", "ML-DSA-65", "none"],
  ])("reads and rates %s", (file, key, sig, severity) => {
    const [c] = chainFile(file).certificates;
    expect([keyLabel(c), signatureLabel(c), assessCert(c).severity]).toEqual([key, sig, severity]);
  });
});

describe("assessCert", () => {
  const cert = (over: Partial<CertInfo>): CertInfo => ({
    role: "intermediate",
    subject: "a",
    issuer: "b",
    keyType: "ec",
    keyBits: null,
    curve: "P-256",
    signatureOid: "1.2.840.10045.4.3.2",
    signature: null,
    validFrom: "",
    validTo: "",
    source: "sent",
    inTrustStore: false,
    ...over,
  });

  it.each([
    ["RSA 1024", { keyType: "rsa", keyBits: 1024, signatureOid: "1.2.840.113549.1.1.11" }],
    ["RSA with MD5", { keyType: "rsa", keyBits: 2048, signatureOid: "1.2.840.113549.1.1.4" }],
    ["RSA with SHA-1", { keyType: "rsa", keyBits: 2048, signatureOid: "1.2.840.113549.1.1.5" }],
    ["ECDSA with SHA-1", { signatureOid: "1.2.840.10045.4.1" }],
    ["DSA", { keyType: "dsa", signatureOid: "1.2.840.113549.1.1.11" }],
    ["a root with RSA 1024", { role: "root", keyType: "rsa", keyBits: 1024, signatureOid: "1.2.840.113549.1.1.5" }],
  ] as [string, Partial<CertInfo>][])("rates %s as high", (_, over) => expect(assessCert(cert(over)).severity).toBe("high"));

  it.each([
    ["ECDSA P-384", { curve: "P-384", signatureOid: "1.2.840.10045.4.3.3" }],
    ["RSA 2048 with RSA-PSS", { keyType: "rsa", keyBits: 2048, signatureOid: "1.2.840.113549.1.1.10" }],
    ["ML-DSA key signed with ECDSA", { keyType: "ml-dsa-65", signatureOid: "1.2.840.10045.4.3.2" }],
    ["a root self-signed with SHA-1", { role: "root", keyType: "rsa", keyBits: 4096, signatureOid: "1.2.840.113549.1.1.5" }],
    ["a root self-signed with MD5", { role: "root", keyType: "rsa", keyBits: 2048, signatureOid: "1.2.840.113549.1.1.4" }],
    ["a root with an unknown signature OID", { role: "root", curve: "P-384", signatureOid: "1.2.3.4" }],
  ] as [string, Partial<CertInfo>][])("rates %s as moderate", (_, over) => expect(assessCert(cert(over)).severity).toBe("moderate"));

  it.each([
    ["ECDSA P-256", {}],
    ["a root with ECDSA P-256", { role: "root" }],
    ["Ed25519", { keyType: "ed25519", curve: null, signatureOid: "1.3.101.112" }],
    ["Ed448", { keyType: "ed448", curve: null, signatureOid: "1.3.101.113" }],
  ] as [string, Partial<CertInfo>][])("rates %s as high (U.S. government list)", (_, over) => {
    const a = assessCert(cert(over));
    expect(a.severity).toBe("high");
    expect(a.summary).toMatch(/Not broken today/);
  });

  it("says a root needs the quantum computer at the time of the attack", () => {
    expect(assessCert(cert({ role: "root", curve: "P-384" })).summary).toContain("at the time of the attack");
  });

  it.each([
    ["an unknown key type", { keyType: "unknown" }],
    ["an unknown signature OID", { signatureOid: "1.2.3.4" }],
  ])("rates %s as informational", (_, over) => expect(assessCert(cert(over)).severity).toBe("info"));

  it("shows OpenSSL's name, then the OID, for unknown signatures", () => {
    expect(signatureLabel(cert({ signatureOid: "1.2.3.4", signature: "foo" }))).toBe("foo");
    expect(signatureLabel(cert({ signatureOid: "1.2.3.4" }))).toBe("1.2.3.4");
  });

  it.each([
    ["2026-12-04T00:00:00Z", "valid"],
    ["2027-01-20T00:00:00Z", "expires-soon"],
    ["2027-02-01T00:00:00Z", "expired"],
    ["2020-01-01T00:00:00Z", "not-yet-valid"],
  ])(`gives the validity on %s (expires soon = ${EXPIRES_SOON_DAYS} days)`, (now, state) => {
    const c = cert({ validFrom: "2026-11-03T08:26:50.000Z", validTo: "2027-01-26T08:26:49.000Z" });
    expect(validity(c, new Date(now))).toBe(state);
  });
});

describe("buildTlsReport with real handshakes", () => {
  const titles = (f: TlsFacts) => buildTlsReport(f).findings.map((x) => `${x.severity}: ${x.title}`);

  it("credits post-quantum key exchange, but still rates the certificates (cloudflare.com)", () => {
    const r = buildTlsReport(facts("cloudflare.com"));
    expect(r.keyExchange).toBe("pq");
    expect(r.overall).toBe("high");
    expect(titles(facts("cloudflare.com"))).toEqual([
      "none: Post-quantum key exchange",
      "high: Certificate keys the U.S. government says to replace quickly",
      "moderate: Certificates a future quantum computer could forge",
    ]);
    expect(r.findings[1].count).toBe(2); // P-256 server and intermediate
    expect(r.findings[2].count).toBe(1); // P-384 root
    expect(r.recommendations[0]).toMatch(/ECDSA P-384 or RSA of at least 3072 bits/);
    expect(r.recommendations.join(" ")).not.toContain("X25519MLKEM768");
  });

  it("rates classical X25519 key exchange High and recommends X25519MLKEM768 (amazon.com)", () => {
    const r = buildTlsReport(facts("amazon.com"));
    expect(r.keyExchange).toBe("classical");
    expect(r.overall).toBe("high");
    expect(r.findings[0]).toMatchObject({ severity: "high", title: "No post-quantum key exchange" });
    expect(r.findings[0].detail).toContain("`X25519`");
    expect(r.findings[0].detail).toContain("December 30, 2026");
    expect(r.findings[0].detail).toContain("harvest now, decrypt later");
    expect(r.recommendations[0]).toContain("`X25519MLKEM768`");
  });

  it("rates a SHA-1 intermediate as high, with TLS 1.2 and trust as context (sha1-intermediate.badssl.com)", () => {
    const r = buildTlsReport(facts("sha1-intermediate.badssl.com"));
    expect(r.overall).toBe("high");
    expect(titles(facts("sha1-intermediate.badssl.com"))).toEqual([
      "high: No post-quantum key exchange",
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
    expect(r.findings.find((x) => x.title === "Certificate not trusted")?.severity).toBe("info");
  });

  it("treats RSA key transport as classical, without forward secrecy (static-rsa.badssl.com)", () => {
    const r = buildTlsReport(facts("static-rsa.badssl.com", noChain));
    expect(r.keyExchange).toBe("classical");
    expect(r.findings[0].detail).toContain("no forward secrecy");
  });

  it("names finite-field Diffie-Hellman by its size and rates it classical (dh2048.badssl.com)", () => {
    const f = facts("dh2048.badssl.com", noChain);
    expect(keyExchangeLabel(f)).toBe("DHE 2048-bit");
    expect(buildTlsReport(f).keyExchange).toBe("classical");
  });

  it("rates an unknown key exchange as informational, never as classical", () => {
    const r = buildTlsReport({ ...facts("cloudflare.com", noChain), group: null, groupType: null });
    expect(r.keyExchange).toBe("unknown");
    expect(r.overall).toBe("info");
    expect(r.recommendations.join(" ")).not.toContain("X25519MLKEM768");
  });

  it("rates a post-quantum site with post-quantum certificates as no findings", () => {
    const r = buildTlsReport(facts("cloudflare.com", chainFile("generated-mldsa65.pem")));
    expect(r.overall).toBe("none");
  });

  it("never calls a site quantum-safe", () => {
    for (const host of Object.keys(handshakes)) {
      const text = JSON.stringify(buildTlsReport(facts(host, host.match(/static-rsa|dh2048/) ? noChain : chainOf(host))));
      expect(text).not.toMatch(/quantum[- ]safe/i);
    }
  });
});

// Chrome Root Program, CCADB public list, 2026-12-04: from March 15, 2027,
// Chrome plans to block chains to a Chrome root "if any CA certificate in the
// chain has an ECDSA P-256 (secp256r1) key". Leaf keys are not affected.
describe("chromeP256", () => {
  const before = new Date("2027-03-14T23:59:59Z");
  const after = new Date("2027-03-15T00:00:00Z");
  const p256 = (host: string) => chromeP256(facts(host), before).p256Cas.map((c) => c.subject);

  it.each([
    ["cloudflare.com", "affected", ["WE1"]],
    ["google.com", "affected", ["WE2"]],
    ["github.com", "affected", ["Sectigo Public Server Authentication CA DV E36"]],
    ["amazon.com", "not-affected", []],
    ["microsoft.com", "not-affected", []],
    ["www.accv.es", "not-affected", []],
    ["untrusted-root.badssl.com", "unknown", []],
    ["sha1-intermediate.badssl.com", "unknown", []],
    ["self-signed.badssl.com", "unknown", []],
  ])("rates %s as %s", (host, status, cas) => {
    expect(chromeP256(facts(host), before).status).toBe(status);
    expect(p256(host)).toEqual(cas);
  });

  it("never flags the server certificate, even with a P-256 key (cloudflare.com)", () => {
    expect(chainOf("cloudflare.com").certificates[0]).toMatchObject({ role: "server", curve: "P-256" });
    const onlyLeaf = { ...facts("cloudflare.com"), certificates: chainOf("cloudflare.com").certificates.filter((c) => c.role !== "intermediate") };
    expect(chromeP256(onlyLeaf, before).status).toBe("not-affected");
  });

  it("flags a P-256 root, not only intermediates", () => {
    const root: CertInfo = { ...chainOf("cloudflare.com").certificates[2], curve: "P-256" };
    const f = { ...facts("amazon.com"), certificates: [...chainOf("amazon.com").certificates.slice(0, 2), root] };
    expect(chromeP256(f, before).p256Cas.map((c) => c.role)).toEqual(["root"]);
  });

  it("changes the wording on March 15, 2027 (UTC)", () => {
    const b = chromeP256(facts("cloudflare.com"), before);
    const a = chromeP256(facts("cloudflare.com"), after);
    expect([b.enforced, b.label]).toEqual([false, "Affected: Chrome plans to stop trusting this chain on March 15, 2027"]);
    expect([a.enforced, a.label]).toEqual([true, "Affected: Chrome's planned date (March 15, 2027) has passed"]);
    expect(b.recommendation).toContain("before March 15, 2027");
    expect(a.recommendation).not.toContain("before");
    expect(b.detail).toContain("based on the chain our check saw");
    expect(b.detail).toContain("From March 15, 2027, Chrome plans to block");
    expect(b.detail).toContain("will show a certificate error");
    expect(a.detail).toContain("The Chrome Root Program expects Chrome 164 and later to reject");
    // After the date, the text still reports a plan, never an enforced fact.
    expect(a.detail).not.toMatch(/no longer trusts|Chrome blocks/);
    expect(chromeP256(facts("amazon.com"), before).detail).toContain("can choose a different chain");
  });

  it("is reported apart from the quantum rating", () => {
    const r = buildTlsReport(facts("cloudflare.com"));
    expect(JSON.stringify(r)).not.toContain("P-256 CA");
    expect(chromeP256(facts("cloudflare.com"), new Date("2026-12-05")).detail).toContain("the U.S. government named P-256 for accelerated replacement");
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
