import { readFileSync } from "node:fs";
import { createServer, connect as tcpConnect, type AddressInfo, type Socket } from "node:net";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { NetError } from "../src/lib/net/host";
import { GITHUB, GITLAB } from "../src/lib/platforms";
import { parseKexinitPacket } from "../src/lib/ssh/kexinit";
import { buildSshServerReport, rateCipher, rateHostKey, rateKex } from "../src/lib/ssh/rating";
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

  it("rates github.com High only for ssh-rsa", () => {
    expect(titles(result("github.com"))).toEqual([
      "none: Post-quantum key exchange available",
      "moderate: Host key algorithms a future quantum computer could forge",
      "high: SHA-1 RSA signatures offered",
    ]);
    expect(buildSshServerReport(result("github.com")).overall).toBe("high");
  });

  it("rates gitlab.com for ssh-dss, ssh-rsa, group14-sha1 and hmac-sha1-96", () => {
    expect(titles(result("gitlab.com"))).toEqual([
      "none: Post-quantum key exchange available",
      "info: SHA-1 key exchange offered for old clients",
      "moderate: Host key algorithms a future quantum computer could forge",
      "high: SHA-1 RSA signatures offered",
      "high: DSA host key offered",
      "info: Legacy MAC algorithms offered",
    ]);
  });
});

describe("buildSshServerReport", () => {
  it("rates a classic-only server Moderate", () => {
    const report = buildSshServerReport(base);
    expect(report.overall).toBe("moderate");
    expect(report.pqKex).toEqual([]);
    expect(titles(base)[0]).toBe("moderate: No post-quantum key exchange");
    expect(report.recommendations[0]).toMatch(/OpenSSH 10\.0/);
  });

  it("never rates a post-quantum server better than its classic host keys", () => {
    const report = buildSshServerReport({ ...base, kex: ["mlkem768x25519-sha256", "curve25519-sha256"] });
    expect(report.overall).toBe("moderate");
  });

  it("rates deprecated key exchange High per RFC 9142", () => {
    for (const k of ["diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "rsa1024-sha1", "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g=="]) {
      expect(rateKex(k).severity, k).toBe("high");
    }
    expect(rateKex("diffie-hellman-group14-sha1").severity).toBe("info");
    expect(rateKex("gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g==").severity).toBe("moderate");
    expect(buildSshServerReport({ ...base, kex: ["diffie-hellman-group1-sha1"] }).overall).toBe("high");
  });

  it("does not rate protocol signals and flags unknown names", () => {
    expect(rateKex("kex-strict-s-v00@openssh.com").mark).toBe("signal");
    expect(rateKex("ext-info-s").severity).toBeNull();
    expect(rateKex("new-kex@example.com")).toMatchObject({ mark: "unknown", severity: "info" });
    expect(rateHostKey("x509v3-sign-rsa")).toMatchObject({ mark: "unknown", severity: "info" });
  });

  it("rates host keys", () => {
    expect(rateHostKey("ssh-rsa-cert-v01@openssh.com").severity).toBe("high");
    expect(rateHostKey("ssh-dss").severity).toBe("high");
    expect(rateHostKey("rsa-sha2-512-cert-v01@openssh.com").severity).toBe("moderate");
    expect(rateHostKey("sk-ssh-ed25519-cert-v01@openssh.com").severity).toBe("moderate");
    expect(rateHostKey("ssh-mldsa44-ed25519").mark).toBe("post-quantum");
  });

  it("labels legacy ciphers and MACs, not as quantum issues", () => {
    const report = buildSshServerReport({ ...base, ciphers: ["aes128-ctr", "arcfour256", "3des-cbc"], macs: ["hmac-sha2-256", "hmac-md5-96"] });
    const cipher = report.findings.find((f) => f.title === "Legacy ciphers offered")!;
    expect(cipher.severity).toBe("high");
    expect(cipher.detail).toMatch(/RFC 8758/);
    expect(cipher.detail).toMatch(/not a quantum issue/);
    expect(report.findings.find((f) => f.title === "Legacy MAC algorithms offered")?.severity).toBe("info");
    expect(buildSshServerReport({ ...base, macs: ["none"] }).overall).toBe("high");
    const des = buildSshServerReport({ ...base, ciphers: ["aes128-ctr", "3des-cbc"] }).findings.find((f) => f.title === "Legacy ciphers offered")!;
    expect(des.severity).toBe("info");
    expect(des.detail).toMatch(/7\.4/);
    expect(rateCipher("blowfish-cbc").severity).toBe("high");
    const ripemd = buildSshServerReport({ ...base, macs: ["hmac-ripemd160"] }).findings.find((f) => f.title === "Legacy MAC algorithms offered")!;
    expect(ripemd.detail).toMatch(/7\.6/);
    expect(ripemd.detail).not.toMatch(/MD5/);
    expect(rateKex("ecdh-sha2-1.3.132.0.10").severity).toBe("moderate");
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
