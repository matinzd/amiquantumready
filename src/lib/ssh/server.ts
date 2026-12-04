// Server only. SSH server check, called by src/pages/api/ssh.ts.
// Placeholder: the SSH server check replaces this file.

import type { Target } from "../net/guard";
import { NetError } from "../net/host";

export async function checkSsh(_target: Target, _signal: AbortSignal): Promise<unknown> {
  throw new NetError("internal", "The SSH server check is not available yet.");
}
