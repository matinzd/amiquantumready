// Elliptic curves the U.S. government named for accelerated replacement.
//
// Source: "USG Follow-Up Joint Statement on Post Quantum Cryptography", ODNI,
// ONCD, NSA, CISA and NIST, December 30, 2026
// (https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography):
//   "We are advising that the following cryptographic algorithms should be
//   migrated to PQC on an accelerated timeline to ensure the security of
//   sensitive information: [...] Cryptography based on Prime Field Elliptic
//   Curves other than P-384 or P-521 (such as EC DH P-256, EC DSA P-256, or
//   Ed25519)". And: "Elliptic curve cryptography should be quickly transitioned
//   in accordance with NSA's CSA and guidance from NIST and CISA."
//
// So every prime field curve except P-384 and P-521 is rated High: P-256,
// Curve25519 (Ed25519, X25519), Curve448 (Ed448, X448), the Brainpool curves
// and secp256k1. P-384 and P-521 stay Moderate (quantum-vulnerable).
// Hybrid post-quantum methods (X25519MLKEM768, mlkem768x25519-sha256,
// ML-DSA-65+Ed25519, ...) are not rated by their classic part: the
// post-quantum part protects them.
//
// The statement does not say the curves are broken, and does not name RSA.

export const USG_STATEMENT = {
  title: "USG Follow-Up Joint Statement on Post Quantum Cryptography",
  date: "December 30, 2026",
  url: "https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography",
};

/** One sentence for a key or algorithm rated High under the statement. */
export const USG_SUMMARY = "Named for accelerated replacement by the U.S. government on December 30, 2026. Not broken today.";

/** Shared explanation for findings. */
export const USG_DETAIL =
  "On December 30, 2026, ODNI, ONCD, the NSA, CISA and NIST said that cryptography based on prime field elliptic curves other than P-384 and P-521, such as P-256 and Ed25519, should move to post-quantum cryptography on an accelerated timeline, after discoveries by frontier AI labs. They did not say these curves are broken, and no public attack breaks them today.";

/** Curves the statement leaves out of the accelerated list. They are still quantum-vulnerable. */
const EXCEPTED = new Set(["p-384", "p384", "nist p-384", "secp384r1", "nistp384", "p-521", "p521", "nist p-521", "secp521r1", "nistp521"]);

const FLAGGED = new Set([
  "p-256",
  "p256",
  "nist p-256",
  "prime256v1",
  "secp256r1",
  "nistp256",
  "x25519",
  "curve25519",
  "ed25519",
  "x448",
  "curve448",
  "ed448",
  "secp256k1",
]);

/**
 * True for a prime field elliptic curve the statement names for accelerated
 * replacement. Accepts the names the parsers use: "nistp256" (SSH),
 * "prime256v1" and "P-256" (TLS), "NIST P-256" and "brainpoolP256r1" (OpenPGP),
 * "X25519" and "Ed25519".
 */
export function isUsgCurve(curve: string | null | undefined): boolean {
  if (!curve) return false;
  const c = curve.trim().toLowerCase();
  if (EXCEPTED.has(c)) return false;
  return FLAGGED.has(c) || c.startsWith("brainpool");
}
