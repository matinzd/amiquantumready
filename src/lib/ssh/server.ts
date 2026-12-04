// Server only. SSH server check, called by src/pages/api/ssh.ts. It reads the
// server's identification line and its first key exchange message (KEXINIT),
// then closes the connection. It never continues the key exchange, so it never
// sees the host key itself.

import type { Socket } from "node:net";
import { connectSsh, readUntil } from "../net/connect";
import type { Target } from "../net/guard";
import { NetError } from "../net/host";
import { helloComplete, parseServerHello, SshProtocolError } from "./kexinit";

/** Sent before we read, because some servers wait for the client's line first. */
export const CLIENT_IDENTIFICATION = "SSH-2.0-AmIQuantumReady\r\n";

/** What the endpoint returns. Plain JSON; src/lib/ssh/rating.ts rates it. */
export interface SshServerResult {
  /** Software version and comments from the identification line, e.g. "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5". */
  software: string;
  /** "2.0", or "1.99" for a server that also speaks SSH 1. */
  protocol: string;
  kex: string[];
  hostKey: string[];
  /** Both directions, client-to-server order first. They are almost always the same. */
  ciphers: string[];
  macs: string[];
  compression: string[];
}

const union = (a: string[], b: string[]) => [...new Set([...a, ...b])];

/** Sends our identification line, then reads the server's line and KEXINIT from `socket`. */
export async function readServer(socket: Socket): Promise<SshServerResult> {
  socket.write(CLIENT_IDENTIFICATION);
  const data = await readUntil(socket, helloComplete);
  try {
    const { identification, kexinit: k } = parseServerHello(data);
    return {
      software: identification.software,
      protocol: identification.protocol,
      kex: k.kex,
      hostKey: k.hostKey,
      ciphers: union(k.ciphersClientToServer, k.ciphersServerToClient),
      macs: union(k.macsClientToServer, k.macsServerToClient),
      compression: union(k.compressionClientToServer, k.compressionServerToClient),
    };
  } catch (e) {
    if (e instanceof SshProtocolError) throw new NetError("network", e.message, { cause: e });
    throw e;
  }
}

/** `port` exists only for tests against a local server; the endpoint never passes it. */
export async function checkSsh(target: Target, signal: AbortSignal, port?: number): Promise<SshServerResult> {
  const socket = await connectSsh(target, signal, port);
  try {
    return await readServer(socket);
  } finally {
    socket.destroy();
  }
}
