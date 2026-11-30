import { describe, expect, it } from "vitest";
import { assessTrace, parseTrace } from "../src/lib/browser";

// Shape of a real response from pq.cloudflareresearch.com/cdn-cgi/trace.
const trace = (kex: string) =>
  `fl=1414f31\nh=pq.cloudflareresearch.com\nip=192.0.2.1\nts=1795999258.000\nvisit_scheme=https\nuag=Mozilla/5.0\ncolo=ARN\nhttp=http/2\nloc=SE\ntls=TLSv1.3\nsni=plaintext\nwarp=off\nkex=${kex}\n`;

describe("parseTrace", () => {
  it("reads key=value lines", () => {
    const t = parseTrace(trace("X25519"));
    expect(t.kex).toBe("X25519");
    expect(t.tls).toBe("TLSv1.3");
    expect(t.uag).toBe("Mozilla/5.0");
  });

  it("keeps values that contain '='", () => {
    expect(parseTrace("uag=a=b\n").uag).toBe("a=b");
  });
});

describe("assessTrace", () => {
  it("rates ML-KEM hybrid key exchange as no findings", () => {
    const r = assessTrace(parseTrace(trace("X25519MLKEM768")));
    expect(r.severity).toBe("none");
    expect(r.detail).toMatch(/ML-KEM/);
    expect(r.detail).not.toMatch(/quantum-safe/);
  });

  it("rates the Kyber draft as informational", () => {
    expect(assessTrace(parseTrace(trace("X25519Kyber768Draft00"))).severity).toBe("info");
  });

  it("rates classic key exchange as moderate", () => {
    const r = assessTrace(parseTrace(trace("X25519")));
    expect(r.severity).toBe("moderate");
    expect(r.detail).toMatch(/Nothing is broken today/);
  });

  it("treats a missing kex as classic, not post-quantum", () => {
    const r = assessTrace(parseTrace("tls=TLSv1.2\n"));
    expect(r.severity).toBe("moderate");
    expect(r.kex).toBe("unknown");
  });
});
