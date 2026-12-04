import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  helloComplete,
  Incomplete,
  parseIdentification,
  parseKexinitPacket,
  parseServerHello,
  SshProtocolError,
} from "../src/lib/ssh/kexinit";

// Real packets captured on 2026-12-04, see test/fixtures/ssh-kexinit/README.md.
const packet = (host: string) => new Uint8Array(readFileSync(join(import.meta.dirname, "fixtures", "ssh-kexinit", `${host}.bin`)));
const bytes = (s: string) => new TextEncoder().encode(s);
const concat = (...parts: Uint8Array[]) => new Uint8Array(parts.flatMap((p) => [...p]));

/** Builds a KEXINIT packet from ten name-lists, with valid framing. */
function buildPacket(lists: string[], { msg = 20, trailing = new Uint8Array(0), padding = 4 } = {}): Uint8Array {
  const body: number[] = [msg, ...new Array(16).fill(7)];
  for (const l of lists) {
    const b = bytes(l);
    body.push((b.length >>> 24) & 255, (b.length >>> 16) & 255, (b.length >>> 8) & 255, b.length & 255, ...b);
  }
  body.push(0, 0, 0, 0, 0, ...trailing);
  const length = 1 + body.length + padding;
  return new Uint8Array([(length >>> 24) & 255, (length >>> 16) & 255, (length >>> 8) & 255, length & 255, padding, ...body, ...new Array(padding).fill(0)]);
}
const LISTS = ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""];

describe("parseKexinitPacket with real captures", () => {
  it("reads github.com", () => {
    const k = parseKexinitPacket(packet("github.com"));
    expect(k.kex).toEqual([
      "mlkem768x25519-sha256",
      "sntrup761x25519-sha512",
      "sntrup761x25519-sha512@openssh.com",
      "curve25519-sha256",
      "curve25519-sha256@libssh.org",
      "ecdh-sha2-nistp256",
      "ecdh-sha2-nistp384",
      "ecdh-sha2-nistp521",
      "diffie-hellman-group-exchange-sha256",
      "kex-strict-s-v00@openssh.com",
    ]);
    expect(k.hostKey).toEqual(["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]);
    expect(k.ciphersClientToServer).toContain("aes256-gcm@openssh.com");
    expect(k.ciphersServerToClient).toEqual(k.ciphersClientToServer);
    expect(k.macsClientToServer.length).toBeGreaterThan(0);
    expect(k.languagesClientToServer).toEqual([]);
    expect(k.firstKexPacketFollows).toBe(false);
  });

  it("reads gitlab.com", () => {
    const k = parseKexinitPacket(packet("gitlab.com"));
    expect(k.kex[0]).toBe("mlkem768x25519-sha256");
    expect(k.kex).toContain("diffie-hellman-group14-sha1");
    expect(k.hostKey).toEqual(["ssh-dss", "ecdsa-sha2-nistp256", "ssh-ed25519", "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa"]);
  });

  it("reads a whole hello with pre-banner lines and LF-only endings", () => {
    const hello = parseServerHello(concat(bytes("Welcome\r\nSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\n"), packet("github.com")));
    expect(hello.identification).toEqual({ protocol: "2.0", software: "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" });
    expect(hello.kexinit.hostKey).toContain("ssh-ed25519");
  });
});

describe("parseIdentification", () => {
  it.each([
    ["SSH-2.0-91c8027f\r\n", "2.0", "91c8027f"],
    ["SSH-1.99-OpenSSH_3.9p1\r\n", "1.99", "OpenSSH_3.9p1"],
    ["SSH-2.0-GitLab-SSHD\r\n", "2.0", "GitLab-SSHD"],
  ])("reads %j", (line, protocol, software) => {
    expect(parseIdentification(bytes(line)).identification).toEqual({ protocol, software });
  });

  it.each([
    ["SSH-1.5-OldServer\r\n", /SSH 1/],
    ["SSH-2.0-\r\n", /malformed/],
    ["SSH-2.0-bad\u0001name\r\n", /malformed/],
    ["SSH-2.0-café\r\n", /malformed/],
    [`SSH-2.0-${"a".repeat(250)}\r\n`, /too long/],
    [`SSH-2.0-${"a".repeat(300)}`, /too long/],
    ["HTTP/1.1 400 Bad Request\r\n".repeat(40), /not answer like an SSH server/],
    ["x".repeat(2000), /not answer like an SSH server/],
  ])("rejects %j", (input, message) => {
    expect(() => parseIdentification(new Uint8Array([...input].map((c) => c.charCodeAt(0))))).toThrow(message);
  });

  it.each(["", "SS", "SSH-2.0-Open", "Hello\r\n"])("waits for more data after %j", (input) => {
    expect(() => parseIdentification(bytes(input))).toThrow(Incomplete);
  });
});

describe("parseKexinitPacket rejects bad input", () => {
  it("waits for every truncated prefix of a real packet", () => {
    const p = packet("gitlab.com");
    for (let n = 0; n < p.length; n++) expect(() => parseKexinitPacket(p.subarray(0, n)), `length ${n}`).toThrow(Incomplete);
  });

  it("accepts a built packet", () => {
    expect(parseKexinitPacket(buildPacket(LISTS)).kex).toEqual(["curve25519-sha256"]);
  });

  it.each([
    ["a huge length", new Uint8Array([0x7f, 0xff, 0xff, 0xff, 4]), /invalid length/],
    ["a zero length", new Uint8Array([0, 0, 0, 0, 4]), /invalid length/],
    ["padding below 4", (() => { const p = buildPacket(LISTS); p[4] = 3; return p; })(), /invalid padding/],
    ["padding past the packet", (() => { const p = buildPacket(LISTS); p[4] = 255; return p; })(), /invalid padding/],
    ["another message", buildPacket(LISTS, { msg: 21 }), /not the start of a key exchange/],
    ["nine name-lists", buildPacket(LISTS.slice(0, 9)), /malformed/],
    ["bytes after the reserved field", buildPacket(LISTS, { trailing: new Uint8Array([1]) }), /malformed/],
    ["an empty name", buildPacket(["curve25519-sha256,", ...LISTS.slice(1)]), /malformed/],
    ["a name with a space", buildPacket(["curve 25519", ...LISTS.slice(1)]), /malformed/],
    ["a name over 64 characters", buildPacket(["a".repeat(65), ...LISTS.slice(1)]), /malformed/],
  ])("rejects %s", (_, input, message) => {
    expect(() => parseKexinitPacket(input)).toThrow(SshProtocolError);
    expect(() => parseKexinitPacket(input)).toThrow(message);
  });

  it("rejects a name-list length that runs past the payload", () => {
    const p = buildPacket(LISTS);
    p[5 + 17 + 3] = 200; // first name-list length
    expect(() => parseKexinitPacket(p)).toThrow(/malformed/);
  });

  it("never throws anything but Incomplete or SshProtocolError on random bytes", () => {
    let seed = 1;
    const rand = () => ((seed = (seed * 1103515245 + 12345) >>> 0) >>> 16) & 255;
    const real = packet("github.com");
    for (let i = 0; i < 2000; i++) {
      const p = Uint8Array.from(real);
      for (let j = 0; j < 4; j++) p[rand() * 3 + (rand() % 3)] = rand();
      try {
        parseKexinitPacket(p);
      } catch (e) {
        expect(e instanceof Incomplete || e instanceof SshProtocolError).toBe(true);
      }
    }
  });
});

describe("helloComplete", () => {
  const hello = concat(bytes("SSH-2.0-91c8027f\r\n"), packet("github.com"));
  it("is false until the whole packet arrives", () => {
    expect(helloComplete(hello.subarray(0, 10))).toBe(false);
    expect(helloComplete(hello.subarray(0, hello.length - 1))).toBe(false);
    expect(helloComplete(hello)).toBe(true);
  });
  it("is true for malformed data, so reading stops", () => {
    expect(helloComplete(bytes("SSH-1.5-x\r\n"))).toBe(true);
  });
});
