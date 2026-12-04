// Server only. Website TLS check, called by src/pages/api/tls.ts.
// Placeholder: the TLS check replaces this file.

import type { Target } from "../net/guard";
import { NetError } from "../net/host";

export async function checkTls(_target: Target, _signal: AbortSignal): Promise<unknown> {
  throw new NetError("internal", "The website check is not available yet.");
}
