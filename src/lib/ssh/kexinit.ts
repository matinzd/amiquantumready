// Parses what an SSH server sends first: its identification line (RFC 4253
// section 4.2) and its first binary packet, SSH_MSG_KEXINIT (RFC 4253 sections
// 6 and 7.1). Pure functions, no I/O. Every length is checked before it is used.

/** RFC 4253 4.2: the identification line is at most 255 characters with CR LF. */
const MAX_IDENT = 255;
/** Longest line we accept before the identification line, and how many such lines. */
const MAX_LINE = 1024;
const MAX_LINES = 32;
/** RFC 4253 6.1: implementations must handle packets up to 35000 bytes. */
const MAX_PACKET = 35000;
/** RFC 4251 6: an algorithm name is at most 64 characters. */
const MAX_NAME = 64;
const SSH_MSG_KEXINIT = 20;

/** The data is valid so far but stops too early. Read more and try again. */
export class Incomplete extends Error {}

/** The server sent something that is not a valid SSH greeting. */
export class SshProtocolError extends Error {}

export interface Identification {
  /** "2.0", or "1.99" for a server that also speaks SSH 1. */
  protocol: string;
  /** Software version and optional comments, e.g. "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5". */
  software: string;
}

export interface Kexinit {
  kex: string[];
  hostKey: string[];
  ciphersClientToServer: string[];
  ciphersServerToClient: string[];
  macsClientToServer: string[];
  macsServerToClient: string[];
  compressionClientToServer: string[];
  compressionServerToClient: string[];
  languagesClientToServer: string[];
  languagesServerToClient: string[];
  firstKexPacketFollows: boolean;
}

export interface ServerHello {
  identification: Identification;
  kexinit: Kexinit;
}

/**
 * Reads the identification line. Returns it and the offset of the first byte
 * after it. Lines before it that do not start with "SSH-" are skipped (RFC 4253
 * 4.2 allows them). Accepts LF without CR, as RFC 4253 suggests for old servers.
 */
export function parseIdentification(data: Uint8Array): { identification: Identification; end: number } {
  let start = 0;
  for (let lines = 0; ; lines++) {
    const newline = data.indexOf(0x0a, start);
    const isIdent = startsWith(data, start, "SSH-");
    const limit = isIdent ? MAX_IDENT : MAX_LINE;
    const tooLong = () =>
      new SshProtocolError(isIdent ? "The server's SSH identification line is too long." : "The server did not answer like an SSH server.");
    if (newline === -1) {
      if (data.length - start >= limit) throw tooLong();
      throw new Incomplete();
    }
    if (newline + 1 - start > limit) throw tooLong();
    if (isIdent) {
      const line = ascii(data, start, newline).replace(/\r$/, "");
      // SSH-protoversion-softwareversion SP comments. Printable US-ASCII only.
      const match = /^SSH-([!-,.-~]+)-([!-~]+)(?: ([ -~]*))?$/.exec(line);
      if (!match) throw new SshProtocolError("The server's SSH identification line is malformed.");
      const [, protocol, version, comments] = match;
      if (protocol !== "2.0" && protocol !== "1.99") throw new SshProtocolError("The server only speaks an old SSH version (SSH 1), which this check does not support.");
      return { identification: { protocol, software: comments ? `${version} ${comments}` : version }, end: newline + 1 };
    }
    if (lines + 1 >= MAX_LINES) throw new SshProtocolError("The server did not answer like an SSH server.");
    start = newline + 1;
  }
}

/** Reads one unencrypted binary packet that holds SSH_MSG_KEXINIT. */
export function parseKexinitPacket(data: Uint8Array): Kexinit {
  if (data.length < 4) throw new Incomplete();
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const packetLength = view.getUint32(0);
  if (packetLength < 2 || packetLength > MAX_PACKET) throw new SshProtocolError("The server sent a key exchange packet with an invalid length.");
  if (data.length < 4 + packetLength) throw new Incomplete();

  const paddingLength = data[4];
  // RFC 4253 6: at least 4 bytes of padding, and the payload cannot be empty.
  if (paddingLength < 4 || paddingLength > packetLength - 2) throw new SshProtocolError("The server sent a key exchange packet with invalid padding.");
  const payload = data.subarray(5, 5 + packetLength - paddingLength - 1);
  return parseKexinitPayload(payload);
}

/** Reads the payload of SSH_MSG_KEXINIT (RFC 4253 7.1). */
export function parseKexinitPayload(payload: Uint8Array): Kexinit {
  const malformed = () => new SshProtocolError("The server sent a malformed key exchange message.");
  if (payload.length < 1) throw malformed();
  if (payload[0] !== SSH_MSG_KEXINIT) throw new SshProtocolError("The server's first message was not the start of a key exchange.");
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  let offset = 1 + 16; // message number and cookie

  const nameList = (): string[] => {
    if (offset + 4 > payload.length) throw malformed();
    const length = view.getUint32(offset);
    offset += 4;
    if (length > payload.length - offset) throw malformed();
    const text = ascii(payload, offset, offset + length);
    offset += length;
    if (text === "") return [];
    const names = text.split(",");
    // RFC 4251 5 and 6: names are non-empty, printable US-ASCII, at most 64 characters.
    if (names.some((n) => !/^[!-~]+$/.test(n) || n.length > MAX_NAME)) throw malformed();
    return names;
  };

  if (offset > payload.length) throw malformed();
  const lists = Array.from({ length: 10 }, nameList);
  if (offset + 5 !== payload.length) throw malformed(); // boolean, then uint32 reserved
  const firstKexPacketFollows = payload[offset] !== 0;

  return {
    kex: lists[0],
    hostKey: lists[1],
    ciphersClientToServer: lists[2],
    ciphersServerToClient: lists[3],
    macsClientToServer: lists[4],
    macsServerToClient: lists[5],
    compressionClientToServer: lists[6],
    compressionServerToClient: lists[7],
    languagesClientToServer: lists[8],
    languagesServerToClient: lists[9],
    firstKexPacketFollows,
  };
}

/** Reads the identification line and the KEXINIT packet that follows it. */
export function parseServerHello(data: Uint8Array): ServerHello {
  const { identification, end } = parseIdentification(data);
  return { identification, kexinit: parseKexinitPacket(data.subarray(end)) };
}

/** True when `data` holds a whole server hello or is already malformed, so reading can stop. */
export function helloComplete(data: Uint8Array): boolean {
  try {
    parseServerHello(data);
    return true;
  } catch (e) {
    return !(e instanceof Incomplete);
  }
}

function startsWith(data: Uint8Array, offset: number, prefix: string): boolean {
  return ascii(data, offset, Math.min(data.length, offset + prefix.length)) === prefix;
}

/** Decodes bytes as Latin-1, so every byte maps to one character and checks see non-ASCII bytes. */
function ascii(data: Uint8Array, start: number, end: number): string {
  let s = "";
  for (let i = start; i < end; i++) s += String.fromCharCode(data[i]);
  return s;
}
