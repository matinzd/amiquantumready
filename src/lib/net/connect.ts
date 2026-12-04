// Server only. Opens one connection to a vetted address on a fixed port, with
// a shared deadline and a cap on bytes read.

import net from "node:net";
import tls from "node:tls";
import { NetError } from "./host";
import type { Target } from "./guard";

/** The whole check (DNS, connect, read) must finish in this time. */
export const TIMEOUT_MS = 8000;
/** Most bytes `readUntil` accepts from one connection. */
export const MAX_BYTES = 64 * 1024;

const timeoutError = () => new NetError("timeout", "The server did not answer in time.");

/** Maps a socket error to a NetError the UI can show. The original error stays in `cause`. */
export function toNetError(e: unknown): NetError {
  if (e instanceof NetError) return e;
  const code = (e as NodeJS.ErrnoException).code;
  if (code === "ECONNREFUSED") return new NetError("refused", "The server refused the connection.", { cause: e });
  if (code === "ETIMEDOUT") return new NetError("timeout", "The server did not answer in time.", { cause: e });
  return new NetError("network", "The connection failed or closed early.", { cause: e });
}

/** Rejects with a timeout NetError when `signal` aborts. */
export function abortable<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(timeoutError());
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(timeoutError());
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
  });
}

function open<S extends net.Socket>(socket: S, ready: string, signal: AbortSignal): Promise<S> {
  // The socket lives until the caller destroys it or the signal aborts. Errors
  // reach callers through the promises below; this listener only stops a late
  // error (for example a destroy on abort) from crashing the function.
  socket.on("error", () => {});
  signal.addEventListener("abort", () => socket.destroy(timeoutError()), { once: true });
  if (signal.aborted) socket.destroy(timeoutError());
  return new Promise((resolve, reject) => {
    const onError = (e: Error) => reject(toNetError(e));
    socket.once("error", onError);
    socket.once(ready, () => {
      socket.off("error", onError);
      resolve(socket);
    });
  });
}

/** Opens a TCP connection to `target.address` on port 22. */
export function connectSsh(target: Target, signal: AbortSignal): Promise<net.Socket> {
  return open(net.connect({ host: target.address, port: 22, family: target.family }), "connect", signal);
}

/**
 * Opens a TLS connection to `target.address` on port 443. SNI is the hostname,
 * or none for an IP literal. Certificates are not verified by default, so the
 * check can report on any certificate; pass your own options to change that.
 */
export function connectTls(target: Target, signal: AbortSignal, options: tls.ConnectionOptions = {}): Promise<tls.TLSSocket> {
  const servername = net.isIP(target.host) ? undefined : target.host;
  const socket = tls.connect({ rejectUnauthorized: false, ...options, host: target.address, port: 443, servername });
  return open(socket, "secureConnect", signal);
}

/**
 * Reads from `socket` until `done(buffer)` returns true, and returns all bytes
 * read. Rejects when the socket closes first or more than `max` bytes arrive.
 * Call it once per connection, right after connecting.
 */
export function readUntil(socket: net.Socket, done: (buffer: Buffer) => boolean, max = MAX_BYTES): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    const finish = (error?: Error) => {
      socket.off("data", onData).off("error", onError).off("close", onClose);
      if (error) reject(error);
      else resolve(buffer);
    };
    const onData = (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > max) {
        socket.destroy();
        finish(new NetError("network", "The server sent more data than expected."));
      } else if (done(buffer)) finish();
    };
    const onError = (e: Error) => finish(toNetError(e));
    const onClose = () => finish(new NetError("network", "The server closed the connection early."));
    socket.on("data", onData).on("error", onError).on("close", onClose);
  });
}
