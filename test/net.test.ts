import { createServer, connect as tcpConnect, type AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { normalizeHost, NetError, readCheckResponse, RATE_LIMITED_MESSAGE } from "../src/lib/net/host";
import { isPublicAddress, resolveDns, vet, type Resolve } from "../src/lib/net/guard";
import { abortable, noIpv6, readUntil, toNetError } from "../src/lib/net/connect";
import { handle, notAllowed } from "../src/lib/net/handler";

describe("normalizeHost", () => {
  it.each([
    ["example.com", "example.com"],
    ["  Example.COM. ", "example.com"],
    ["bücher.de", "xn--bcher-kva.de"],
    ["8.8.8.8", "8.8.8.8"],
    ["0x7f.1", "127.0.0.1"],
    ["2130706433.", "127.0.0.1"], // the guard then blocks it
    ["017700000001.0.0.1", null],
    ["[2606:4700::1111]", "2606:4700::1111"],
    ["2606:4700:0:0:0:0:0:1111", "2606:4700::1111"],
    ["[::ffff:127.0.0.1]", "::ffff:7f00:1"],
  ])("accepts %j as %j", (input, out) => expect(normalizeHost(input)).toBe(out));

  it.each([
    "",
    "localhost",
    "intranet",
    "https://example.com",
    "example.com/path",
    "example.com:443",
    "user@example.com",
    "exa mple.com",
    "example.com?x",
    "example.com#x",
    "%65xample.com",
    "-bad.example.com",
    "a..b",
    "1.2.3.4.5",
    "[::1]:22",
    "[example.com]",
    `${"a".repeat(64)}.com`,
  ])("rejects %j", (input) => expect(normalizeHost(input)).toBeNull());
});

describe("isPublicAddress", () => {
  it.each(["8.8.8.8", "1.1.1.1", "104.16.132.229", "2606:4700::1111", "2a00:1450:4001:80b::200e", "2620:fe::fe", "64:ff9b::808:808", "64:ff9b::1.1.1.1"])(
    "allows %s",
    (ip) => expect(isPublicAddress(ip)).toBe(true),
  );

  it.each([
    ["0.0.0.0", "this network"],
    ["10.1.2.3", "private"],
    ["100.64.0.1", "CGNAT"],
    ["100.100.100.200", "Alibaba metadata"],
    ["127.0.0.1", "loopback"],
    ["127.255.255.254", "loopback"],
    ["169.254.169.254", "cloud metadata"],
    ["172.16.0.1", "private"],
    ["172.31.255.255", "private"],
    ["192.0.0.170", "NAT64 discovery"],
    ["192.0.0.9", "PCP anycast"],
    ["192.0.2.1", "TEST-NET-1"],
    ["192.31.196.1", "AS112-v4"],
    ["192.52.193.1", "AMT"],
    ["192.88.99.1", "6to4 relay"],
    ["192.168.1.1", "private"],
    ["192.175.48.1", "AS112 direct delegation"],
    ["198.18.0.1", "benchmarking"],
    ["198.51.100.7", "TEST-NET-2"],
    ["203.0.113.9", "TEST-NET-3"],
    ["224.0.0.251", "multicast"],
    ["240.0.0.1", "reserved"],
    ["255.255.255.255", "broadcast"],
    ["::", "unspecified"],
    ["::1", "loopback"],
    ["::ffff:127.0.0.1", "IPv4-mapped loopback"],
    ["::ffff:7f00:1", "IPv4-mapped loopback, hex"],
    ["::ffff:169.254.169.254", "IPv4-mapped metadata"],
    ["::ffff:8.8.8.8", "IPv4-mapped, even public"],
    ["::127.0.0.1", "IPv4-compatible"],
    ["::ffff:0:a00:1", "IPv4-translated (SIIT)"],
    ["64:ff9b::a00:1", "NAT64 to 10.0.0.1"],
    ["64:ff9b::169.254.169.254", "NAT64 to metadata"],
    ["64:ff9b::7f00:1", "NAT64 to loopback"],
    ["64:ff9b:1::1", "local NAT64"],
    ["100::1", "discard"],
    ["100:0:0:1::1", "dummy prefix"],
    ["2001::1", "Teredo"],
    ["2001:0:4136:e378:8000:63bf:3fff:fdd2", "Teredo"],
    ["2001:1::1", "PCP anycast"],
    ["2001:2::1", "benchmarking"],
    ["2001:3::1", "AMT"],
    ["2001:4:112::1", "AS112-v6"],
    ["2001:10::1", "ORCHID"],
    ["2001:20::1", "ORCHIDv2"],
    ["2001:30::1", "drone remote ID"],
    ["2001:db8::1", "documentation"],
    ["2002:7f00:1::1", "6to4 of 127.0.0.1"],
    ["2002:808:808::1", "6to4 of a public address"],
    ["2620:4f:8000::1", "AS112"],
    ["3fff::1", "documentation"],
    ["5f00::1", "SRv6"],
    ["fc00::1", "unique local"],
    ["fd00:ec2::254", "AWS metadata"],
    ["fe80::1", "link-local"],
    ["fec0::1", "site-local"],
    ["ff02::1", "multicast"],
    ["not-an-ip", "not an address"],
  ])("blocks %s (%s)", (ip) => expect(isPublicAddress(ip)).toBe(false));
});

const fakeDns =
  (records: Record<string, { v4?: string[]; v6?: string[] }>): Resolve =>
  async (host) => ({ v4: records[host]?.v4 ?? [], v6: records[host]?.v6 ?? [] });

describe("vet", () => {
  const dns = fakeDns({
    "example.com": { v4: ["93.184.215.14"], v6: ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"] },
    "v6only.example": { v6: ["2606:4700::1111"] },
    "rebind.example": { v4: ["8.8.8.8", "10.0.0.1"] },
    "sneaky6.example": { v4: ["8.8.8.8"], v6: ["::ffff:127.0.0.1"] },
    "metadata.example": { v4: ["169.254.169.254"] },
  });
  const kind = (p: Promise<unknown>) => p.then(() => "ok", (e: NetError) => e.kind);

  it("prefers IPv4", async () => {
    expect(await vet("Example.com", dns)).toEqual({ host: "example.com", address: "93.184.215.14", family: 4 });
  });
  it("uses IPv6 when there is no IPv4", async () => {
    expect(await vet("v6only.example", dns)).toEqual({ host: "v6only.example", address: "2606:4700::1111", family: 6 });
  });
  it("accepts a public IP literal without DNS", async () => {
    const noDns: Resolve = () => Promise.reject(new Error("no DNS for literals"));
    expect(await vet("1.1.1.1", noDns)).toEqual({ host: "1.1.1.1", address: "1.1.1.1", family: 4 });
    expect(await vet("[2606:4700::1111]", noDns)).toEqual({ host: "2606:4700::1111", address: "2606:4700::1111", family: 6 });
  });
  it.each(["rebind.example", "sneaky6.example", "metadata.example", "127.0.0.1", "0x7f.1", "[::1]", "169.254.169.254"])(
    "blocks %s",
    async (host) => expect(await kind(vet(host, dns))).toBe("blocked"),
  );
  it("reports a name without addresses as not found", async () => {
    expect(await kind(vet("nothing.example", dns))).toBe("not-found");
  });
  it.each(["localhost", "https://example.com/", "example.com:22"])("rejects %s as invalid", async (host) => {
    expect(await kind(vet(host, dns))).toBe("invalid");
  });
  it("keeps the hostname out of error messages", async () => {
    for (const host of ["secret-name.example", "rebind.example", "bad_host!"]) {
      const error = await vet(host, dns).catch((e: Error) => e);
      expect((error as Error).message).not.toContain(host);
    }
  });
});

describe("connect helpers", () => {
  it("maps socket errors to kinds", () => {
    const err = (code: string) => Object.assign(new Error(code), { code });
    expect(toNetError(err("ECONNREFUSED")).kind).toBe("refused");
    expect(toNetError(err("ETIMEDOUT")).kind).toBe("timeout");
    expect(toNetError(err("ECONNRESET")).kind).toBe("network");
  });

  it("rejects with a timeout when the signal aborts", async () => {
    const controller = new AbortController();
    const pending = abortable(new Promise(() => {}), controller.signal);
    controller.abort();
    await expect(pending).rejects.toMatchObject({ kind: "timeout" });
  });

  async function serve(reply: (socket: import("node:net").Socket) => void) {
    const server = createServer(reply);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const socket = tcpConnect((server.address() as AddressInfo).port, "127.0.0.1");
    return { socket, close: () => (socket.destroy(), server.close()) };
  }

  it("reads until done, across chunks", async () => {
    const { socket, close } = await serve((s) => {
      s.write("SSH-2.0-");
      setTimeout(() => s.write("test\r\nrest"), 10);
    });
    const data = await readUntil(socket, (b) => b.includes("\r\n"));
    expect(data.toString()).toMatch(/^SSH-2.0-test\r\n/);
    close();
  });

  it("stops at the byte cap", async () => {
    const { socket, close } = await serve((s) => s.write(Buffer.alloc(2048)));
    await expect(readUntil(socket, () => false, 1024)).rejects.toMatchObject({ kind: "network" });
    close();
  });

  it("reports a timeout when a silent server's socket is destroyed on abort", async () => {
    const { socket, close } = await serve(() => {});
    setTimeout(() => socket.destroy(new NetError("timeout", "Too slow.")), 20);
    await expect(readUntil(socket, () => false)).rejects.toMatchObject({ kind: "timeout" });
    close();
  });

  it("rejects when the server closes first", async () => {
    const { socket, close } = await serve((s) => s.end("partial"));
    await expect(readUntil(socket, () => false)).rejects.toMatchObject({ kind: "network" });
    close();
  });
});

describe("handle", () => {
  const post = (body: string, type = "application/json") =>
    new Request("https://amiquantumready.org/api/tls/", { method: "POST", headers: { "Content-Type": type }, body });
  const echo = async (target: unknown) => target;

  it("runs the check for a public host and does not cache", async () => {
    const res = await handle(post('{"host":"1.1.1.1"}'), echo);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(await res.json()).toEqual({ result: { host: "1.1.1.1", address: "1.1.1.1", family: 4 } });
  });

  it.each([
    ['{"host":"127.0.0.1"}', 403, "blocked"],
    ['{"host":"[fd00:ec2::254]"}', 403, "blocked"],
    ['{"host":"https://example.com/"}', 400, "invalid"],
    ['{"host":42}', 400, "invalid"],
    ["not json", 400, "invalid"],
    ["null", 400, "invalid"],
    [JSON.stringify({ host: "a".repeat(2000) }), 413, "invalid"],
  ])("answers %s with %i %s", async (body, status, kind) => {
    const res = await handle(post(body), echo);
    expect(res.status).toBe(status);
    expect((await res.json()).error.kind).toBe(kind);
  });

  it("requires a JSON content type", async () => {
    const res = await handle(post('{"host":"1.1.1.1"}', "text/plain"), echo);
    expect(res.status).toBe(415);
  });

  it("maps check errors, and hides unexpected ones", async () => {
    const refused = await handle(post('{"host":"1.1.1.1"}'), () => Promise.reject(new NetError("refused", "Refused.")));
    expect([refused.status, (await refused.json()).error.kind]).toEqual([502, "refused"]);
    const crash = await handle(post('{"host":"1.1.1.1"}'), () => Promise.reject(new Error("boom at 1.1.1.1")));
    const body = await crash.json();
    expect([crash.status, body.error.kind]).toEqual([500, "internal"]);
    expect(body.error.message).not.toContain("1.1.1.1");
  });

  it("stops a check that ignores the signal at the deadline", async () => {
    const res = await handle(post('{"host":"1.1.1.1"}'), () => new Promise(() => {}));
    expect([res.status, (await res.json()).error.kind]).toEqual([504, "timeout"]);
  }, 12000);

  it("aborts the signal after the check returns", async () => {
    let seen: AbortSignal | undefined;
    await handle(post('{"host":"1.1.1.1"}'), async (_t, signal) => (seen = signal));
    expect(seen?.aborted).toBe(true);
  });

  it("rejects other methods with 405", async () => {
    const res = notAllowed();
    expect(res.status).toBe(405);
    expect(res.headers.get("allow")).toBe("POST");
  });
});

describe("noIpv6", () => {
  const v6 = { host: "ipv6.example", address: "2606:4700::1111", family: 6 as const };
  const v4 = { host: "example.com", address: "93.184.215.14", family: 4 as const };
  const fail = (code: string) => toNetError(Object.assign(new Error("x"), { code }));

  it.each(["ENETUNREACH", "EHOSTUNREACH", "EADDRNOTAVAIL"])("explains %s for an IPv6-only host", (code) => {
    const e = noIpv6(fail(code), v6) as NetError;
    expect(e.kind).toBe("network");
    expect(e.message).toBe("This host has only IPv6 addresses, and our server cannot reach IPv6 yet.");
  });

  it("leaves IPv4 targets and other errors alone", () => {
    const unreachable = fail("ENETUNREACH");
    expect(noIpv6(unreachable, v4)).toBe(unreachable);
    const refused = fail("ECONNREFUSED");
    expect(noIpv6(refused, v6)).toBe(refused);
  });
});

describe("resolveDns", () => {
  it("cancels its queries when the signal aborts", async () => {
    const controller = new AbortController();
    const start = Date.now();
    const lookup = resolveDns("example.com", controller.signal).catch((e: NetError) => e);
    controller.abort();
    const e = await lookup;
    expect(e).toBeInstanceOf(NetError);
    expect(((e as NetError).cause as NodeJS.ErrnoException).code).toBe("ECANCELLED");
    expect(Date.now() - start).toBeLessThan(500);
  });

  it("passes the signal from vet to the resolver", async () => {
    const seen: (AbortSignal | undefined)[] = [];
    const signal = new AbortController().signal;
    await vet("example.com", async (_host, s) => (seen.push(s), { v4: ["93.184.215.14"], v6: [] }), signal);
    expect(seen).toEqual([signal]);
  });
});

describe("readCheckResponse", () => {
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

  it("returns the result", async () => {
    expect(await readCheckResponse(json(200, { result: { a: 1 } }))).toEqual({ result: { a: 1 } });
  });

  it("returns our error kind and message", async () => {
    expect(await readCheckResponse(json(403, { error: { kind: "blocked", message: "No." } }))).toEqual({ kind: "blocked", message: "No." });
  });

  it.each([
    ["Vercel's JSON", json(429, { error: { code: "429", message: "Rate limited" } })],
    ["an HTML page", new Response("<html>Too Many Requests</html>", { status: 429, headers: { "Content-Type": "text/html" } })],
    ["an empty body", new Response(null, { status: 429 })],
  ])("explains a 429 with %s", async (_, res) => {
    expect(await readCheckResponse(res)).toEqual({ kind: "rate-limited", message: RATE_LIMITED_MESSAGE });
  });

  it.each([
    ["an HTML error page", new Response("<html>Gateway Timeout</html>", { status: 504 })],
    ["an error with an unknown kind", json(500, { error: { kind: "FUNCTION_INVOCATION_FAILED" } })],
    ["JSON that is not an object", json(502, "oops")],
    ["a result with an error status", json(500, { result: { a: 1 } })],
  ])("never crashes on %s", async (_, res) => {
    expect(await readCheckResponse(res)).toEqual({ kind: "unknown", message: null });
  });
});
