// Server only. Rebuilds the certificate path from the certificates the server
// sent and our trust store, and turns it into the plain JSON the report needs.
// Each field is picked by hand: the full certificate is never sent, and some
// Node.js values (the RSA exponent) are BigInts that JSON cannot hold.

import { X509Certificate } from "node:crypto";
import { getCACertificates } from "node:tls";
import { curveName, type CertInfo, type CertRole, type ChainFacts } from "./assess";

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

const subjectName = (x: X509Certificate) => commonName(x.subject) ?? x.subjectAltName?.match(/DNS:([^,\s]+)/)?.[1] ?? orgName(x.subject) ?? "No name";
const issuerName = (x: X509Certificate) => commonName(x.issuer) ?? orgName(x.issuer) ?? "No name";

function describe(x: X509Certificate, role: CertRole, sent: boolean, inTrustStore: boolean): CertInfo {
  return {
    role,
    subject: subjectName(x),
    issuer: issuerName(x),
    ...key(x),
    signatureOid: x.signatureAlgorithmOid,
    signature: x.signatureAlgorithm ?? null,
    validFrom: x.validFromDate.toISOString(),
    validTo: x.validToDate.toISOString(),
    source: sent ? "sent" : "trust-store",
    inTrustStore,
  };
}

/** True when `parent`'s key signed `child`. False for keys OpenSSL cannot load. */
function signs(parent: X509Certificate, child: X509Certificate): boolean {
  try {
    return child.checkIssued(parent) && child.verify(parent.publicKey);
  } catch {
    return false;
  }
}

/** Longest path we build. Public chains have 3 or 4 certificates. */
const MAX_DEPTH = 8;

/**
 * Builds the path from the leaf to a root the way OpenSSL does by default
 * (trusted certificates first): for each certificate, an issuer from the
 * trust store wins over one the server sent. So when a server sends a
 * cross-signed copy of a root that the store holds, the path ends at the
 * store's root, and the copy is listed as unused. `openssl verify
 * -show_chain` gives the same paths for the test fixtures.
 */
export function buildChain(sentDer: Buffer[], store: X509Certificate[]): ChainFacts {
  const sent = sentDer.map((der) => new X509Certificate(der));
  const sentPrints = new Set(sent.map((x) => x.fingerprint256));
  const storePrints = new Set(store.map((x) => x.fingerprint256));
  const path = sent.slice(0, 1);
  let rootFound = false;
  while (path.length > 0 && path.length <= MAX_DEPTH) {
    const top = path[path.length - 1];
    if (signs(top, top)) {
      rootFound = true;
      break;
    }
    const onPath = (x: X509Certificate) => path.some((p) => p.fingerprint256 === x.fingerprint256);
    const issuer = [...store, ...sent].find((x) => !onPath(x) && signs(x, top));
    if (!issuer) break;
    path.push(issuer);
  }
  const certificates = path.map((x, i) => {
    const role: CertRole = i === 0 ? "server" : rootFound && i === path.length - 1 ? "root" : "intermediate";
    return describe(x, role, sentPrints.has(x.fingerprint256), storePrints.has(x.fingerprint256));
  });
  const unused = sent
    .filter((x) => !path.some((p) => p.fingerprint256 === x.fingerprint256))
    .map((x) => ({ subject: subjectName(x), issuer: issuerName(x) }));
  return { certificates, rootFound, unused };
}

let defaultStore: X509Certificate[] | undefined;

/** The root certificates Node.js trusts by default (the Mozilla list it ships with). Parsed once. */
export const trustStore = () => (defaultStore ??= getCACertificates("default").map((pem) => new X509Certificate(pem)));
