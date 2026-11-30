// Looks up the OpenPGP key published for an email address on keys.openpgp.org
// (VKS API). It only returns keys whose owner verified the address.
// Runs in the visitor's browser; keys.openpgp.org sees the email address.

import { ScanError } from "./scan";

const VKS = "https://keys.openpgp.org/vks/v1/by-email/";

// Deliberately simple: one "@", no spaces, a dot in the domain.
export const isValidEmail = (email: string) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;

export async function lookupEmailKey(email: string): Promise<string> {
  if (!isValidEmail(email)) throw new ScanError("invalid", "That is not a valid email address.");
  let res: Response;
  try {
    res = await fetch(VKS + encodeURIComponent(email));
  } catch {
    throw new ScanError("network", "Could not reach keys.openpgp.org. Check your connection and try again.");
  }
  if (res.status === 404)
    throw new ScanError("not-found", "keys.openpgp.org has no verified key for this email address.");
  if (res.status === 429) throw new ScanError("rate-limit", "keys.openpgp.org is limiting requests. Wait a minute and try again.");
  if (!res.ok) throw new ScanError("api", `keys.openpgp.org returned an error (HTTP ${res.status}). Try again later.`);
  return res.text();
}
