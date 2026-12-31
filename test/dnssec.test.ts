import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { lookupDomain, normalizeDomain } from "../src/lib/dns";
import { assessDnskey, buildDomainReport, parseDnskey, type DomainFacts } from "../src/lib/dnssec";
import { ScanError } from "../src/lib/scan";

// Real DNSKEY records and parent DS key tags, fetched from Google Public DNS on 2026-11-30.
const fixtures: Record<string, { dnskey: string[]; dsKeyTags: number[] }> = JSON.parse(
  readFileSync(join(import.meta.dirname, "fixtures", "dnskey.json"), "utf8"),
);
const keys = (d: string) => fixtures[d].dnskey.map(parseDnskey);

describe("parseDnskey with real records", () => {
  it("reads ECDSA P-256 keys (cloudflare.com)", () => {
    const k = keys("cloudflare.com");
    expect(k.map((x) => x.algorithm)).toEqual([13, 13]);
    expect(k.map((x) => x.role).sort()).toEqual(["KSK", "ZSK"]);
    expect(k.every((x) => x.bits === null)).toBe(true);
  });

  it("reads RSA modulus sizes per role (checked against an independent decoder)", () => {
    const sizes = (d: string) => keys(d).map((x) => `${x.role}:${x.bits}`).sort();
    expect(sizes("verisign.com")).toEqual(["KSK:2048", "ZSK:1024"]);
    expect(sizes("usa.gov")).toEqual(["KSK:1024", "ZSK:1024"]);
  });

  it.each(Object.keys(fixtures))("computes the KSK key tag that the parent's DS record names (%s)", (d) => {
    const ksk = keys(d).filter((x) => x.role === "KSK");
    expect(ksk.length).toBeGreaterThan(0);
    for (const k of ksk) expect(fixtures[d].dsKeyTags).toContain(k.keyTag);
  });

  it("rejects malformed data", () => {
    expect(() => parseDnskey("257 3")).toThrow();
  });
});

describe("assessDnskey", () => {
  const key = (algorithm: number, bits: number | null = null) => ({ algorithm, bits, role: "KSK" as const, keyTag: 1 });

  it.each([1, 3, 5, 6, 7, 12])("rates algorithm %i (IANA: must not sign) as high", (a) => {
    expect(assessDnskey(key(a, 2048)).severity).toBe("high");
  });
  it("rates RSA below 2048 bits as high", () => expect(assessDnskey(key(8, 1024)).severity).toBe("high"));
  it.each([[8, 2048], [10, 4096], [14], [17], [23]])("rates algorithm %i as moderate", (a, bits?: number) => {
    expect(assessDnskey(key(a, bits ?? null)).severity).toBe("moderate");
  });
  it.each([13, 15, 16])("rates algorithm %i as high (U.S. government list)", (a) => {
    const r = assessDnskey(key(a));
    expect(r.severity).toBe("high");
    expect(r.summary).toMatch(/Not broken today/);
  });
  it("never rates the experimental ML-DSA algorithm as no findings", () => {
    expect(assessDnskey(key(18)).severity).toBe("info");
  });
  it("rates unknown algorithms as informational", () => expect(assessDnskey(key(99)).severity).toBe("info"));
});

describe("buildDomainReport", () => {
  const facts = (over: Partial<DomainFacts>): DomainFacts => ({ zone: "example.com", keys: [], validated: true, chain: null, ...over });

  it("reports an unsigned domain as informational, never as no findings", () => {
    const r = buildDomainReport(facts({ validated: false }));
    expect(r.overall).toBe("info");
    expect(r.findings[0].title).toBe("DNSSEC is not enabled");
  });

  it("rates a zone by its weakest key", () => {
    const r = buildDomainReport(facts({ keys: [...keys("cloudflare.com"), ...keys("usa.gov")] }));
    expect(r.overall).toBe("high");
    expect(r.findings.find((f) => f.title === "RSA keys below 2048 bits")?.count).toBe(2);
  });

  it("rates ECDSA P-256 zones as high and names the parent zones", () => {
    const r = buildDomainReport(facts({ keys: keys("cloudflare.com"), chain: { root: [8], tld: [13], tldName: "com" } }));
    expect(r.overall).toBe("high");
    expect(r.findings.find((f) => f.title === "DNSSEC keys the U.S. government says to replace quickly")?.count).toBe(keys("cloudflare.com").length);
    expect(r.recommendations.join(" ")).toMatch(/algorithm 14/);
    expect(JSON.stringify(r)).toMatch(/root zone uses RSA\/SHA-256, and \.com uses ECDSA P-256\/SHA-256/);
  });

  it("treats a validation failure as a configuration problem, not a weakness", () => {
    const r = buildDomainReport(facts({ keys: keys("cloudflare.com"), validated: false, validationError: "No DNSKEY matches DS RRs" }));
    expect(r.overall).toBe("high");
    const f = r.findings.find((x) => x.title.startsWith("Google Public DNS could not validate"));
    expect(f?.severity).toBe("info");
    expect(f?.detail).toMatch(/No DNSKEY matches DS RRs/);
  });

  it("flags published keys that are not in effect", () => {
    const r = buildDomainReport(facts({ keys: keys("cloudflare.com"), validated: false }));
    expect(r.findings.some((f) => f.title === "DNSSEC keys are published but not in effect")).toBe(true);
  });
});

describe("normalizeDomain", () => {
  it.each([
    ["example.com", "example.com"],
    ["Example.COM.", "example.com"],
    ["https://www.example.com/path?q=1", "www.example.com"],
    ["  example.org  ", "example.org"],
    ["bücher.de", "xn--bcher-kva.de"],
    ["com", "com"],
  ])("%s -> %s", (input, out) => expect(normalizeDomain(input)).toBe(out));

  it.each(["", "exa mple.com", "-bad.com", "bad-.com", "192.168.1.1", "a..b", "x".repeat(64) + ".com"])("rejects %j", (input) => {
    expect(normalizeDomain(input)).toBeNull();
  });
});

describe("lookupDomain", () => {
  type Resp = { Status: number; AD?: boolean; Answer?: { name: string; type: number; data: string }[]; Comment?: string; extended_dns_errors?: { info_code: number; extra_text: string }[] };
  const CF = fixtures["cloudflare.com"].dnskey;

  /** Routes by "name|type" (and "|cd" for checking-disabled queries). */
  function mockDns(routes: Record<string, Resp>) {
    const fn = vi.fn(async (url: string) => {
      const u = new URL(url);
      const key = `${u.searchParams.get("name")}|${u.searchParams.get("type")}${u.searchParams.get("cd") ? "|cd" : ""}`;
      return new Response(JSON.stringify(routes[key] ?? { Status: 0 }), { status: 200 });
    });
    vi.stubGlobal("fetch", fn);
    return fn;
  }
  const dnskeys = (name: string, data: string[], AD = true): Resp => ({ Status: 0, AD, Answer: data.map((d) => ({ name: `${name}.`, type: 48, data: d })) });
  const soa = (name: string): Resp => ({ Status: 0, Answer: [{ name: `${name}.`, type: 6, data: "ns. host. 1 2 3 4 5" }] });

  afterEach(() => vi.unstubAllGlobals());

  it("finds a signed zone and its parent chain", async () => {
    mockDns({ "example.com|DNSKEY": dnskeys("example.com", CF), ".|DNSKEY": dnskeys("", fixtures["verisign.com"].dnskey), "com|DNSKEY": dnskeys("com", CF) });
    const f = await lookupDomain("example.com");
    expect(f.zone).toBe("example.com");
    expect(f.keys).toHaveLength(2);
    expect(f.validated).toBe(true);
    expect(f.chain).toEqual({ root: [8], tld: [13], tldName: "com" });
  });

  it("walks up from a host name to its zone", async () => {
    mockDns({ "www.example.com|DNSKEY": { Status: 0 }, "www.example.com|SOA": { Status: 0 }, "example.com|DNSKEY": dnskeys("example.com", CF) });
    expect((await lookupDomain("www.example.com")).zone).toBe("example.com");
  });

  it("ignores another zone's keys reached through a CNAME", async () => {
    mockDns({
      "www.example.com|DNSKEY": { Status: 0, Answer: [{ name: "www.example.com.", type: 5, data: "cdn.net." }, ...dnskeys("cdn.net", CF).Answer!] },
      "www.example.com|SOA": { Status: 0, Answer: [{ name: "www.example.com.", type: 5, data: "cdn.net." }, ...soa("cdn.net").Answer!] },
      "example.com|DNSKEY": { Status: 0 },
      "example.com|SOA": soa("example.com"),
    });
    const f = await lookupDomain("www.example.com");
    expect(f.zone).toBe("example.com");
    expect(f.keys).toHaveLength(0);
  });

  it("stops at an unsigned zone apex instead of reporting the TLD's keys", async () => {
    mockDns({ "unsigned.com|DNSKEY": { Status: 0 }, "unsigned.com|SOA": soa("unsigned.com"), "com|DNSKEY": dnskeys("com", CF) });
    const f = await lookupDomain("unsigned.com");
    expect(f.zone).toBe("unsigned.com");
    expect(f.keys).toHaveLength(0);
    expect(f.chain).toBeNull();
  });

  it("reads keys with checking disabled when validation fails", async () => {
    mockDns({
      "broken.org|DNSKEY": { Status: 2, Comment: "DNSSEC validation failure.", extended_dns_errors: [{ info_code: 9, extra_text: "No DNSKEY matches DS RRs of broken.org" }] },
      "broken.org|DNSKEY|cd": dnskeys("broken.org", CF, false),
    });
    const f = await lookupDomain("broken.org");
    expect(f.validationError).toBe("No DNSKEY matches DS RRs of broken.org");
    expect(f.keys).toHaveLength(2);
    expect(f.validated).toBe(false);
  });

  it("reports domains that do not exist", async () => {
    mockDns({ "nope.example|DNSKEY": { Status: 3 } });
    const e = await lookupDomain("nope.example").catch((x) => x);
    expect(e).toBeInstanceOf(ScanError);
    expect((e as ScanError).kind).toBe("not-found");
  });

  it("reports network failures", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("Failed to fetch"))));
    expect(((await lookupDomain("example.com").catch((x) => x)) as ScanError).kind).toBe("network");
  });
});
