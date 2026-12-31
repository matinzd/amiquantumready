import { readFileSync } from "node:fs";
import { createServer, connect as tcpConnect, type AddressInfo, type Socket } from "node:net";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { NetError } from "../src/lib/net/host";
import { GITHUB, GITLAB } from "../src/lib/platforms";
import { parseKexinitPacket } from "../src/lib/ssh/kexinit";
import { buildSshServerReport, rateHostKey, rateKex } from "../src/lib/ssh/rating";
import { CLIENT_IDENTIFICATION, readServer, type SshServerResult } from "../src/lib/ssh/server";

const capture = (host: string) => readFileSync(join(import.meta.dirname, "fixtures", "ssh-kexinit", `${host}.bin`));

/** The endpoint result for a captured host, as readServer would build it. */
function result(host: string, software = "test"): SshServerResult {
  const k = parseKexinitPacket(new Uint8Array(capture(host)));
  return { software, protocol: "2.0", kex: k.kex, hostKey: k.hostKey, ciphers: k.ciphersClientToServer, macs: k.macsClientToServer, compression: k.compressionClientToServer };
}

const base: SshServerResult = {
  software: "test",
  protocol: "2.0",
  kex: ["curve25519-sha256", "ext-info-s"],
  hostKey: ["ssh-ed25519"],
  ciphers: ["aes128-ctr"],
  macs: ["hmac-sha2-256"],
  compression: ["none"],
};
/** A classic-only server on RSA and P-384, which the U.S. government list leaves out. */
const p384: SshServerResult = { ...base, kex: ["ecdh-sha2-nistp384", "ext-info-s"], hostKey: ["rsa-sha2-512", "ecdsa-sha2-nistp384"] };
const titles = (r: SshServerResult) => buildSshServerReport(r).findings.map((f) => `${f.severity}: ${f.title}`);

describe("buildSshServerReport with real captures", () => {
  it.each([
    ["github.com", GITHUB.pqKex],
    ["gitlab.com", GITLAB.pqKex],
  ])("%s offers post-quantum key exchange that matches platforms.ts", (host, pqKex) => {
    const report = buildSshServerReport(result(host));
    expect(new Set(report.pqKex.map((n) => n.replace(/@openssh\.com$/, "")))).toEqual(new Set(pqKex));
    expect(report.findings.find((f) => f.title === "Post-quantum key exchange available")?.severity).toBe("none");
    expect(report.findings.some((f) => f.title === "No post-quantum key exchange")).toBe(false);
  });

  it("rates github.com High for its Ed25519 and P-256 host keys, with ssh-rsa as legacy for old clients", () => {
    expect(titles(result("github.com"))).toEqual([
      "none: Post-quantum key exchange available",
      "moderate: Host key algorithms a future quantum computer could forge",
      "high: Host key algorithms the U.S. government says to replace quickly",
      "info: Legacy host key algorithms offered for old clients",
    ]);
    const report = buildSshServerReport(result("github.com"));
    expect(report.overall).toBe("high");
    expect(report.findings.find((f) => f.severity === "high")?.detail).toMatch(/`ssh-ed25519` and `ecdsa-sha2-nistp256`.*December 30, 2026.*not say these curves are broken/);
  });

  it("rates gitlab.com High for its host keys, with ssh-dss, ssh-rsa, group14-sha1 and hmac-sha1-96 as legacy", () => {
    const report = buildSshServerReport(result("gitlab.com"));
    expect(titles(result("gitlab.com"))).toEqual([
      "none: Post-quantum key exchange available",
      "info: Legacy key exchange methods offered for old clients",
      "moderate: Host key algorithms a future quantum computer could forge",
      "high: Host key algorithms the U.S. government says to replace quickly",
      "info: Legacy host key algorithms offered for old clients",
      "info: Legacy MAC algorithms offered for old clients",
    ]);
    expect(report.overall).toBe("high");
    const hostKey = report.findings.find((f) => f.title.startsWith("Legacy host key"))!;
    expect(hostKey.detail).toMatch(/`ssh-dss` and `ssh-rsa`/);
    expect(hostKey.detail).toMatch(/RFC 8332/);
    expect(hostKey.detail).toMatch(/not for the RSA key type/);
  });
});

describe("buildSshServerReport", () => {
  const severityOf = (r: SshServerResult, title: string) => buildSshServerReport(r).findings.find((f) => f.title === title)?.severity;

  it("rates a classic-only server on P-384 and RSA Moderate", () => {
    const report = buildSshServerReport(p384);
    expect(report.overall).toBe("moderate");
    expect(report.pqKex).toEqual([]);
    expect(titles(p384)[0]).toBe("moderate: No post-quantum key exchange");
    expect(report.recommendations[0]).toMatch(/OpenSSH 9\.9 or later/);
  });

  it("rates classic curve25519 and P-256 key exchange and Ed25519 host keys High (U.S. government list)", () => {
    expect(titles(base)).toEqual(["high: No post-quantum key exchange", "high: Host key algorithms the U.S. government says to replace quickly"]);
    for (const k of ["curve25519-sha256", "curve25519-sha256@libssh.org", "curve448-sha512", "ecdh-sha2-nistp256"]) expect(rateKex(k).usg, k).toBe(true);
    for (const k of ["ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group16-sha512", "mlkem768x25519-sha256"]) expect(rateKex(k).usg, k).toBeUndefined();
    for (const k of ["ssh-ed25519", "ecdsa-sha2-nistp256", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com"])
      expect(rateHostKey(k).usg, k).toBe(true);
    for (const k of ["ecdsa-sha2-nistp384", "rsa-sha2-512", "ssh-mldsa44-ed25519"]) expect(rateHostKey(k).usg, k).toBeUndefined();
    expect(buildSshServerReport({ ...base, kex: ["mlkem768x25519-sha256", "curve25519-sha256"], hostKey: ["rsa-sha2-512"] }).overall).toBe("moderate");
  });

  it("never rates a post-quantum server better than its classic host keys", () => {
    expect(buildSshServerReport({ ...p384, kex: ["mlkem768x25519-sha256", "ecdh-sha2-nistp384"] }).overall).toBe("moderate");
    expect(buildSshServerReport({ ...base, kex: ["mlkem768x25519-sha256", "curve25519-sha256"] }).overall).toBe("high");
  });

  it("marks names per RFC 9142", () => {
    for (const k of ["diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "rsa1024-sha1", "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g=="]) {
      expect(rateKex(k), k).toEqual({ name: k, mark: "legacy", weak: true });
    }
    expect(rateKex("diffie-hellman-group14-sha1")).toEqual({ name: "diffie-hellman-group14-sha1", mark: "legacy" });
    expect(rateKex("gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g==").mark).toBe("quantum-vulnerable");
    expect(rateKex("ecdh-sha2-1.3.132.0.10").mark).toBe("quantum-vulnerable");
  });

  it("rates weak key exchange High only when nothing else is offered", () => {
    const only = { ...base, kex: ["diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "ext-info-s"] };
    expect(severityOf(only, "Only weak key exchange methods offered")).toBe("high");
    expect(buildSshServerReport(only).overall).toBe("high");
    const mixed = { ...p384, kex: ["ecdh-sha2-nistp384", "diffie-hellman-group1-sha1"] };
    expect(severityOf(mixed, "Legacy key exchange methods offered for old clients")).toBe("info");
    expect(buildSshServerReport(mixed).overall).toBe("moderate");
    // group14-sha1 is allowed (MAY), so it is never High, even alone.
    const group14 = { ...p384, kex: ["diffie-hellman-group14-sha1"] };
    expect(buildSshServerReport(group14).overall).toBe("moderate");
    const only14 = buildSshServerReport(group14).findings.find((f) => f.title === "Only legacy key exchange methods offered")!;
    expect(only14.severity).toBe("info");
    expect(only14.detail).toMatch(/may fail to connect/);
    expect(only14.detail).not.toMatch(/also offers|only old clients/);
  });

  it("does not rate protocol signals and flags unknown names", () => {
    expect(rateKex("kex-strict-s-v00@openssh.com").mark).toBe("signal");
    expect(rateKex("new-kex@example.com").mark).toBe("unknown");
    expect(rateHostKey("x509v3-sign-rsa").mark).toBe("unknown");
    expect(severityOf({ ...base, kex: ["new-kex@example.com"] }, "Unrecognized key exchange methods")).toBe("info");
  });

  it("rates host keys", () => {
    expect(rateHostKey("ssh-rsa-cert-v01@openssh.com").weak).toBe(true);
    expect(rateHostKey("ssh-dss").weak).toBe(true);
    expect(rateHostKey("rsa-sha2-512-cert-v01@openssh.com").mark).toBe("quantum-vulnerable");
    expect(rateHostKey("sk-ssh-ed25519-cert-v01@openssh.com").mark).toBe("quantum-vulnerable");
    expect(rateHostKey("ssh-mldsa44-ed25519").mark).toBe("post-quantum");
    expect(severityOf({ ...base, hostKey: ["ssh-rsa", "ssh-dss"] }, "Only weak host key algorithms offered")).toBe("high");
    expect(severityOf({ ...base, hostKey: ["rsa-sha2-256", "ssh-rsa"] }, "Legacy host key algorithms offered for old clients")).toBe("info");
  });

  it("labels legacy ciphers, not as quantum issues", () => {
    const mixed = buildSshServerReport({ ...base, ciphers: ["aes128-ctr", "arcfour256", "3des-cbc"] });
    const cipher = mixed.findings.find((f) => f.title === "Legacy ciphers offered for old clients")!;
    expect(cipher.severity).toBe("info");
    expect(cipher.detail).toMatch(/RFC 8758/);
    expect(cipher.detail).toMatch(/7\.4/);
    expect(cipher.detail).toMatch(/not a quantum issue/);
    expect(severityOf({ ...base, ciphers: ["arcfour256", "blowfish-cbc"] }, "Only weak ciphers offered")).toBe("high");
    // OpenSSH 7.4: "64-bit block ciphers are not safe", so 3des-cbc alone is High.
    expect(severityOf({ ...base, ciphers: ["3des-cbc"] }, "Only weak ciphers offered")).toBe("high");
  });

  it("labels legacy MACs, and does not force a weak MAC when an AEAD cipher is offered", () => {
    expect(severityOf({ ...base, macs: ["hmac-sha2-256", "hmac-md5-96"] }, "Legacy MAC algorithms offered for old clients")).toBe("info");
    expect(severityOf({ ...base, macs: ["none"] }, "Only weak MAC algorithms offered")).toBe("high");
    expect(buildSshServerReport({ ...p384, ciphers: ["aes128-gcm@openssh.com"], macs: ["none"] }).overall).toBe("moderate");
    const ripemd = buildSshServerReport({ ...base, macs: ["hmac-sha2-256", "hmac-ripemd160"] }).findings.find((f) => f.title.startsWith("Legacy MAC"))!;
    expect(ripemd.detail).toMatch(/7\.6/);
    expect(ripemd.detail).not.toMatch(/MD5/);
    expect(ripemd.severity).toBe("info");
    // hmac-ripemd160 was only removed, with no statement that it is weak: legacy, never High.
    const onlyRipemd = buildSshServerReport({ ...p384, macs: ["hmac-ripemd160"] });
    expect(onlyRipemd.overall).toBe("moderate");
    const f = onlyRipemd.findings.find((x) => x.title === "Only legacy MAC algorithms offered")!;
    expect(f.severity).toBe("info");
    expect(f.detail).toMatch(/offers only legacy MAC algorithms: `hmac-ripemd160`.*may fail to connect/);
    expect(buildSshServerReport({ ...base, ciphers: ["chacha20-poly1305@openssh.com"], macs: ["hmac-md5"] }).findings.find((x) => x.title === "Only legacy MAC algorithms offered")?.detail).toMatch(/built-in integrity/);
  });

  it("never calls a server quantum-safe", () => {
    for (const host of ["github.com", "gitlab.com"]) {
      const r = buildSshServerReport(result(host));
      expect(JSON.stringify(r)).not.toMatch(/quantum[- ]safe|quantum[- ]proof/i);
    }
  });
});

describe("readServer", () => {
  async function serve(reply: (s: Socket, received: () => string) => void) {
    const server = createServer((s) => {
      let received = "";
      s.on("data", (d) => (received += d.toString("latin1")));
      reply(s, () => received);
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const socket = tcpConnect((server.address() as AddressInfo).port, "127.0.0.1");
    await new Promise((r) => socket.once("connect", r));
    return { socket, close: () => (socket.destroy(), server.close()) };
  }

  it("sends our line and reads a hello split across chunks", async () => {
    let got = "";
    const hello = Buffer.concat([Buffer.from("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"), capture("gitlab.com")]);
    const { socket, close } = await serve((s, received) => {
      s.write(hello.subarray(0, 30));
      setTimeout(() => s.write(hello.subarray(30, 400)), 5);
      setTimeout(() => ((got = received()), s.write(hello.subarray(400))), 15);
    });
    const r = await readServer(socket);
    close();
    expect(got).toBe(CLIENT_IDENTIFICATION);
    expect(r.software).toBe("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5");
    expect(r.kex[0]).toBe("mlkem768x25519-sha256");
    expect(r.hostKey).toContain("ssh-dss");
    expect(r.ciphers).toContain("aes256-gcm@openssh.com");
  });

  it("turns a non-SSH answer into a network error without the host", async () => {
    const { socket, close } = await serve((s) => s.write("HTTP/1.1 400 Bad Request\r\n".repeat(40)));
    const error = await readServer(socket).catch((e) => e);
    close();
    expect(error).toBeInstanceOf(NetError);
    expect(error.kind).toBe("network");
    expect(error.message).toMatch(/not answer like an SSH server/);
  });

  it("reports a server that closes early", async () => {
    const { socket, close } = await serve((s) => s.end("SSH-2.0-x\r\n"));
    const error = await readServer(socket).catch((e) => e);
    close();
    expect(error).toBeInstanceOf(NetError);
    expect(error.kind).toBe("network");
  });
});
