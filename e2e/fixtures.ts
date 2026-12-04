// Endpoint and third-party API responses for the deterministic suite, built
// from the real captures in test/fixtures/ with the project's own parsers, so
// the browser gets exactly what the server functions would send.

import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parseServerHello } from "../src/lib/ssh/kexinit";
import type { SshServerResult } from "../src/lib/ssh/server";
import type { TlsFacts } from "../src/lib/tls/assess";
import { buildChain } from "../src/lib/tls/cert";

const fixtures = join(import.meta.dirname, "..", "test", "fixtures");
const read = (...parts: string[]) => readFileSync(join(fixtures, ...parts));

// TLS: handshakes.json plus the PEM chain and the trust store roots, as checkTls returns them.
const pems = (file: string) => read("tls", file).toString().match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)!.map((p) => new X509Certificate(p));
const roots = pems("roots.pem");
const handshakes: Record<string, Omit<TlsFacts, "certificates" | "rootFound" | "unused">> = JSON.parse(read("tls", "handshakes.json").toString());
function tlsFacts(host: string): TlsFacts {
  // Round-trip through JSON, like the endpoint response.
  return JSON.parse(JSON.stringify({ ...handshakes[host], ...buildChain(pems(`${host}.pem`).map((x) => x.raw), roots) }));
}

/** X25519MLKEM768 with an ECDSA P-256 chain. */
export const TLS_CLOUDFLARE = tlsFacts("cloudflare.com");
/** X25519 with an RSA 2048 chain. */
export const TLS_AMAZON = tlsFacts("amazon.com");
/** A root the server sent that is not in the trust store. */
export const TLS_UNTRUSTED_ROOT = tlsFacts("untrusted-root.badssl.com");
/** Expired chain whose root is not in the trust store. */
export const TLS_SHA1_INTERMEDIATE = tlsFacts("sha1-intermediate.badssl.com");

// SSH: the captured KEXINIT packets, mapped like readServer in src/lib/ssh/server.ts.
const union = (a: string[], b: string[]) => [...new Set([...a, ...b])];
function sshResult(host: string, identification: string): SshServerResult {
  const data = Buffer.concat([Buffer.from(`${identification}\r\n`), read("ssh-kexinit", `${host}.bin`)]);
  const { identification: id, kexinit: k } = parseServerHello(new Uint8Array(data));
  return {
    software: id.software,
    protocol: id.protocol,
    kex: k.kex,
    hostKey: k.hostKey,
    ciphers: union(k.ciphersClientToServer, k.ciphersServerToClient),
    macs: union(k.macsClientToServer, k.macsServerToClient),
    compression: union(k.compressionClientToServer, k.compressionServerToClient),
  };
}

export const SSH_GITHUB = sshResult("github.com", "SSH-2.0-91c8027f");

/** Synthetic, not captured: modelled on the default lists of an OpenSSH 7.4 server with RSA, ECDSA and Ed25519 host keys. */
export const SSH_OPENSSH_74: SshServerResult = {
  software: "OpenSSH_7.4",
  protocol: "2.0",
  kex: [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group14-sha1",
  ],
  hostKey: ["ssh-rsa", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"],
  ciphers: ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"],
  macs: ["umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"],
  compression: ["none", "zlib@openssh.com"],
};

/** Synthetic: the OpenSSH 7.4 lists, but only ssh-rsa (SHA-1) and ssh-dss host keys. */
export const SSH_WEAK_HOST_KEYS: SshServerResult = { ...SSH_OPENSSH_74, hostKey: ["ssh-rsa", "ssh-dss"] };

// GitHub and GitLab: real keys from test/fixtures, in the API response shapes.
export const SSH_ED25519 = read("ed25519-256.pub").toString().trim();
export const SSH_RSA_2048 = read("rsa-2048.pub").toString().trim();
export const PGP_RSA_3072 = read("pgp", "rsa3072.asc").toString();
export const PGP_ED25519 = read("pgp", "ed25519.asc").toString();

export const GITHUB_USER = { login: "octo", name: "Octo Cat", avatar_url: "https://avatars.githubusercontent.com/u/583231?v=4", html_url: "https://github.com/octo" };
export const GITLAB_USER = { id: 42, username: "fox", name: "Fox", avatar_url: null, web_url: "https://gitlab.com/fox" };

// DNSSEC: Cloudflare's real DNSKEY records (ECDSA P-256, algorithm 13).
const dnskeys: Record<string, { dnskey: string[] }> = JSON.parse(read("dnskey.json").toString());
export const dnskeyAnswer = (name: string, data: string[]) => ({
  Status: 0,
  AD: true,
  Answer: data.map((d) => ({ name: `${name}.`, type: 48, data: d })),
});
export const DNSKEY_CLOUDFLARE = dnskeys["cloudflare.com"].dnskey;
export const DNSKEY_VERISIGN = dnskeys["verisign.com"].dnskey;

/** A /cdn-cgi/trace response from pq.cloudflareresearch.com. */
export const TRACE_PQ = ["fl=29f", "h=pq.cloudflareresearch.com", "ip=192.0.2.1", "ts=1764800000.000", "visit_scheme=https", "http=http/2", "loc=NL", "tls=TLSv1.3", "sni=plaintext", "kex=X25519MLKEM768", ""].join("\n");
