// Runs checkSsh and checkTls end to end against local servers, through the
// same connect code the endpoints use. Only the port differs: the endpoints
// always use 22 and 443, and tests pass a local port.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Target } from "../src/lib/net/guard";
import { NetError } from "../src/lib/net/host";
import { checkSsh } from "../src/lib/ssh/server";
import { checkTls } from "../src/lib/tls/check";

const LOCAL: Target = { host: "localhost", address: "127.0.0.1", family: 4 };
const capture = (host: string) => readFileSync(join(import.meta.dirname, "fixtures", "ssh-kexinit", `${host}.bin`));

/** Starts `server` on a free local port. `close()` resolves only when every connection has ended. */
async function listen(server: Server) {
  const sockets = new Set<Socket>();
  server.on("connection", (s: Socket) => {
    sockets.add(s);
    s.on("close", () => sockets.delete(s)).on("error", () => {});
    // Read (and drop) what the client sends, so the server sees the client close.
    if (!(server instanceof tls.Server)) s.resume();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return {
    port: (server.address() as AddressInfo).port,
    /** Open connections on the server side. */
    sockets,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

/** Waits until the client has closed every connection, or fails after `ms`. */
async function allClosed(sockets: Set<Socket>, ms = 1000) {
  const end = Date.now() + ms;
  while (sockets.size > 0 && Date.now() < end) await new Promise((r) => setTimeout(r, 10));
  expect(sockets.size, "connections left open").toBe(0);
}

const error = (p: Promise<unknown>) => p.then(() => null, (e) => e as NetError);

describe("checkSsh against a local server", () => {
  it("reads a real KEXINIT", async () => {
    const hello = Buffer.concat([Buffer.from("SSH-2.0-OpenSSH_10.2\r\n"), capture("github.com")]);
    const srv = await listen(createServer((s) => s.write(hello)));
    const result = await checkSsh(LOCAL, AbortSignal.timeout(5000), srv.port);
    await allClosed(srv.sockets);
    await srv.close();
    expect(result.software).toBe("OpenSSH_10.2");
    expect(result.kex[0]).toBe("mlkem768x25519-sha256");
    expect(result.hostKey).toContain("ssh-ed25519");
  });

  it("returns a timeout and closes the connection when the deadline passes", async () => {
    const srv = await listen(createServer(() => {})); // accepts, never answers
    const start = Date.now();
    const e = await error(checkSsh(LOCAL, AbortSignal.timeout(150), srv.port));
    expect(e).toBeInstanceOf(NetError);
    expect(e?.kind).toBe("timeout");
    expect(Date.now() - start).toBeLessThan(2000);
    await allClosed(srv.sockets);
    await srv.close();
  });

  it("stops reading at 64 KiB", async () => {
    // 31 lines before the identification line are allowed, then a packet of
    // the largest allowed size: about 67 KB in all, so the byte cap stops it.
    const before = Buffer.from(`${"x".repeat(1020)}\r\n`.repeat(31));
    const header = Buffer.from([0, 0, 0x88, 0xb8, 4]); // packet_length 35000, padding 4
    const srv = await listen(
      createServer((s) => {
        s.on("error", () => {});
        s.write(Buffer.concat([before, Buffer.from("SSH-2.0-big\r\n"), header]));
        s.write(Buffer.alloc(35000, 1));
      }),
    );
    const e = await error(checkSsh(LOCAL, AbortSignal.timeout(5000), srv.port));
    expect(e?.kind).toBe("network");
    expect(e?.message).toMatch(/more data than expected/);
    await allClosed(srv.sockets);
    await srv.close();
  });

  it("reports a refused connection", async () => {
    const srv = await listen(createServer());
    const port = srv.port;
    await srv.close();
    expect((await error(checkSsh(LOCAL, AbortSignal.timeout(2000), port)))?.kind).toBe("refused");
  });
});

describe("checkTls against a local server", () => {
  let tmp: string;
  const file = (name: string) => readFileSync(join(tmp, name));
  const openssl = (...args: string[]) => execFileSync("openssl", args, { stdio: "ignore" });

  beforeAll(() => {
    tmp = mkdtempSync(join(tmpdir(), "server-checks-"));
    const ec = ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=localhost"];
    openssl(...ec, "-keyout", join(tmp, "key.pem"), "-out", join(tmp, "cert.pem"));
    // About 170 KB of names: more than OpenSSL accepts for a certificate list
    // (100 kB). They go in a config file, because Linux limits one argument to 128 KiB.
    const names = Array.from({ length: 4000 }, (_, i) => `DNS.${i + 1} = host-${i}.padding-padding-padding.example`).join("\n");
    writeFileSync(join(tmp, "big.cnf"), `[req]\ndistinguished_name = dn\nx509_extensions = ext\n[dn]\n[ext]\nsubjectAltName = @names\n[names]\n${names}\n`);
    openssl(...ec, "-config", join(tmp, "big.cnf"), "-keyout", join(tmp, "big-key.pem"), "-out", join(tmp, "big.pem"));
  });
  afterAll(() => rmSync(tmp, { recursive: true, force: true }));

  const tlsServer = (key: Buffer, cert: Buffer) => {
    const server = tls.createServer({ key, cert }, (s) => s.end());
    server.on("tlsClientError", () => {});
    return server;
  };

  it("completes a handshake with the default client settings", async () => {
    const srv = await listen(tlsServer(file("key.pem"), file("cert.pem")));
    const facts = await checkTls(LOCAL, AbortSignal.timeout(5000), srv.port);
    await allClosed(srv.sockets);
    await srv.close();
    expect(facts).toMatchObject({ protocol: "TLSv1.3", group: "X25519MLKEM768", authorized: false });
    expect(facts.certificates).toHaveLength(1);
    expect(facts.certificates[0]).toMatchObject({ subject: "localhost", keyType: "ec" });
  });

  it("returns a timeout and closes the connection when the deadline passes", async () => {
    const srv = await listen(createServer(() => {})); // TCP only, never answers the ClientHello
    const e = await error(checkTls(LOCAL, AbortSignal.timeout(150), srv.port));
    expect(e).toBeInstanceOf(NetError);
    expect(e?.kind).toBe("timeout");
    await allClosed(srv.sockets);
    await srv.close();
  });

  it("refuses a certificate list larger than OpenSSL accepts", async () => {
    const srv = await listen(tlsServer(file("big-key.pem"), file("big.pem")));
    const e = await error(checkTls(LOCAL, AbortSignal.timeout(5000), srv.port));
    expect(e?.kind).toBe("network");
    expect(e?.message).toMatch(/larger than/);
    await allClosed(srv.sockets);
    await srv.close();
  });
});
