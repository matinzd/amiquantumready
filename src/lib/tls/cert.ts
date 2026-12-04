// Server only. Turns DER certificates into the plain JSON the report needs.
// Each field is picked by hand: the full certificate is never sent, and some
// Node.js values (the RSA exponent) are BigInts that JSON cannot hold.

import { X509Certificate } from "node:crypto";
import { curveName, type CertInfo } from "./assess";

/** The last CN in a distinguished name as Node.js prints it ("C=US\nCN=x"). */
const commonName = (dn: string) => dn.split("\n").findLast((l) => l.startsWith("CN="))?.slice(3) ?? null;
const orgName = (dn: string) => dn.split("\n").find((l) => l.startsWith("O="))?.slice(2) ?? null;

function key(x: X509Certificate): Pick<CertInfo, "keyType" | "keyBits" | "curve"> {
  try {
    const k = x.publicKey;
    const d = k.asymmetricKeyDetails ?? {};
    return { keyType: k.asymmetricKeyType ?? "unknown", keyBits: d.modulusLength ?? null, curve: d.namedCurve ? curveName(d.namedCurve) : null };
  } catch {
    // OpenSSL cannot load this key type.
    return { keyType: "unknown", keyBits: null, curve: null };
  }
}

export function describeCertificate(x: X509Certificate): CertInfo {
  const dns = x.subjectAltName?.match(/DNS:([^,\s]+)/)?.[1];
  return {
    subject: commonName(x.subject) ?? dns ?? orgName(x.subject) ?? "No name",
    issuer: commonName(x.issuer) ?? orgName(x.issuer) ?? "No name",
    ...key(x),
    signatureOid: x.signatureAlgorithmOid,
    signature: x.signatureAlgorithm ?? null,
    validFrom: x.validFromDate.toISOString(),
    validTo: x.validToDate.toISOString(),
  };
}

/**
 * Describes a chain, leaf first. Self-signed certificates after the leaf are
 * roots: browsers already have them, and Node.js can add one from its own
 * trust store, so they are left out. A self-signed leaf stays.
 */
export function describeChain(ders: Buffer[]): CertInfo[] {
  return ders
    .map((der) => new X509Certificate(der))
    .filter((x, i) => i === 0 || !x.checkIssued(x))
    .map(describeCertificate);
}
