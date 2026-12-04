// Server only. Website TLS check, called by src/pages/api/tls.ts. Opens one
// TLS connection to port 443 with Node.js's default settings, which offer the
// post-quantum X25519MLKEM768 group (test/tls.test.ts checks this), and reads
// what the server chose.

import type { X509Certificate } from "node:crypto";
import type { TLSSocket } from "node:tls";
import { connectTls } from "../net/connect";
import type { Target } from "../net/guard";
import { NetError } from "../net/host";
import type { TlsFacts } from "./assess";
import { buildChain, trustStore } from "./cert";

/** Gives TLS handshake failures a clearer message. Other errors pass through. */
export function handshakeError(e: unknown): unknown {
  const code = e instanceof NetError ? (e.cause as NodeJS.ErrnoException | undefined)?.code : undefined;
  if (!code?.startsWith("ERR_SSL_")) return e;
  if (/UNSUPPORTED_PROTOCOL|PROTOCOL_VERSION/.test(code)) {
    return new NetError("network", "The server supports only TLS 1.1 or older. These versions are deprecated (RFC 8996), so we do not connect with them.", { cause: e });
  }
  if (code === "ERR_SSL_DH_KEY_TOO_SMALL") {
    return new NetError("network", "The server uses a Diffie-Hellman key below 2048 bits, which is too weak today (NIST SP 800-131A), so we do not connect with it.", { cause: e });
  }
  if (code === "ERR_SSL_EXCESSIVE_MESSAGE_SIZE") {
    return new NetError("network", "The server sent a certificate list larger than our TLS library accepts (100 kB), so the check stopped.", { cause: e });
  }
  if (/WRONG_VERSION_NUMBER|PACKET_LENGTH_TOO_LONG|RECORD_LAYER_FAILURE/.test(code)) {
    return new NetError("network", "The server on port 443 did not answer with TLS.", { cause: e });
  }
  return new NetError("network", "The TLS handshake failed. The server may support only old TLS versions or cipher suites.", { cause: e });
}

/**
 * The certificates the server sent, in the order it sent them. Unlike
 * getPeerCertificate(true), this walk adds nothing from the trust store.
 */
function sentCertificates(socket: TLSSocket): Buffer[] {
  const ders: Buffer[] = [];
  const seen = new Set<string>();
  let cert: X509Certificate | undefined = socket.getPeerX509Certificate();
  while (cert && !seen.has(cert.fingerprint256)) {
    seen.add(cert.fingerprint256);
    ders.push(cert.raw);
    cert = cert.issuerCertificate;
  }
  return ders;
}

/** `port` exists only for tests against a local server; the endpoint never passes it. */
export async function checkTls(target: Target, signal: AbortSignal, port?: number): Promise<TlsFacts> {
  let socket: TLSSocket;
  try {
    socket = await connectTls(target, signal, {}, port);
  } catch (e) {
    throw handshakeError(e);
  }
  try {
    const kx = (socket.getEphemeralKeyInfo() ?? {}) as { type?: string; name?: string; size?: number };
    return {
      protocol: socket.getProtocol() ?? "unknown",
      cipher: socket.getCipher().standardName,
      group: kx.name ?? null,
      groupType: kx.type ?? null,
      groupBits: kx.size ?? null,
      authorized: socket.authorized,
      authorizationError: socket.authorized ? null : String(socket.authorizationError ?? "unknown"),
      ...buildChain(sentCertificates(socket), trustStore()),
    };
  } finally {
    socket.destroy();
  }
}
