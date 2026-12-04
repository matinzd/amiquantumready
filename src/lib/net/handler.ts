// Server only. Shared request handling for the endpoints in src/pages/api/.
// The hostname comes only in the POST body, so it is never in a URL, and this
// file never logs anything.

import { abortable, TIMEOUT_MS } from "./connect";
import { resolveDns, vet, type Target } from "./guard";
import { NetError, type NetErrorKind } from "./host";

/** A server-side check. It must stop when `signal` aborts and must not log. */
export type Check<T> = (target: Target, signal: AbortSignal) => Promise<T>;

const MAX_BODY_BYTES = 1024;

const STATUS: Record<NetErrorKind, number> = {
  invalid: 400,
  blocked: 403,
  "not-found": 404,
  refused: 502,
  network: 502,
  timeout: 504,
  internal: 500,
};

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers },
  });
}

const failure = (status: number, kind: NetErrorKind, message: string, headers?: Record<string, string>) =>
  json(status, { error: { kind, message } }, headers);

/** Reads at most `max` bytes of the body, or returns null when it is larger. */
async function readBody(request: Request, max: number): Promise<string | null> {
  if (Number(request.headers.get("content-length") ?? 0) > max) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Answers every method except POST. */
export const notAllowed = () => failure(405, "invalid", "Use POST.", { Allow: "POST" });

/**
 * Runs `check` for the host in a JSON body `{ "host": "example.com" }`.
 * Requiring JSON also means a browser on another site must send a CORS
 * preflight first, which fails because we send no CORS headers.
 */
export async function handle<T>(request: Request, check: Check<T>): Promise<Response> {
  if (!request.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return failure(415, "invalid", "Send a JSON body.");
  }
  const text = await readBody(request, MAX_BODY_BYTES);
  if (text === null) return failure(413, "invalid", "The request body is too large.");
  let host: unknown;
  try {
    host = (JSON.parse(text) as { host?: unknown } | null)?.host;
  } catch {
    host = undefined;
  }
  if (typeof host !== "string") return failure(400, "invalid", 'Send a JSON body like {"host": "example.com"}.');

  const controller = new AbortController();
  const signal = AbortSignal.any([AbortSignal.timeout(TIMEOUT_MS), controller.signal]);
  try {
    const target = await abortable(vet(host, resolveDns, signal), signal);
    return json(200, { result: await abortable(check(target, signal), signal) });
  } catch (e) {
    const error = e instanceof NetError ? e : new NetError("internal", "The check failed. Try again later.");
    return failure(STATUS[error.kind], error.kind, error.message);
  } finally {
    controller.abort(); // Closes any socket the check left open.
  }
}
