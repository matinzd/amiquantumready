# TLS captures

Captured on 2026-12-04.

## Certificate chains (`<host>.pem`)

The certificates each server sent, in the order it sent them (leaf first):

```sh
openssl s_client -connect <host>:443 -servername <host> -showcerts </dev/null | awk '/BEGIN CERT/,/END CERT/'
```

| File | Certificates | Notes |
| --- | --- | --- |
| `cloudflare.com.pem` | 3 | ECDSA P-256 leaf. The last one is GTS Root R4, cross-signed by GlobalSign with RSA. |
| `google.com.pem` | 3 | ECDSA P-256 leaf, same cross-signed GTS Root R4. |
| `amazon.com.pem` | 3 | RSA 2048 leaf (`*.peg.a2z.com`). |
| `microsoft.com.pem` | 4 | RSA 2048 leaf, RSA 4096 intermediates. The server also sends the self-signed DigiCert Global Root G2. |
| `github.com.pem` | 3 | ECDSA P-256 leaf. The last one is Sectigo Root E46, cross-signed by USERTrust ECC. The trust store holds the self-signed Sectigo Root E46. |
| `sha1-intermediate.badssl.com.pem` | 2 | Expired. The intermediate is signed with SHA-1. |
| `self-signed.badssl.com.pem` | 1 | Self-signed RSA 2048 leaf. |
| `untrusted-root.badssl.com.pem` | 2 | The server sends a self-signed root that is not in the trust store. |
| `www.accv.es.pem` | 3 | The leaf has no CN. The path ends at ACCVRAIZ1 from the trust store, a root self-signed with SHA-1. |

## Trust store roots (`roots.pem`)

The four roots the paths above end at (GTS Root R4, DigiCert Global Root G2,
Sectigo Public Server Authentication Root E46, ACCVRAIZ1), copied from
`tls.getCACertificates("default")` in Node.js 24.22.1. The path tests use
this file, so they do not depend on the Node.js version. One test checks that
the running Node.js store still holds these four roots. The paths were
cross-checked with `openssl verify -show_chain -no_check_time -CAfile
<the whole Node.js store> -untrusted <sent intermediates> <leaf>`.

## Generated certificates (`generated-*.pem`)

Self-signed certificates made with OpenSSL 4.1 for key types no public site
uses. The private keys were not kept.

```sh
openssl req -x509 -newkey rsa:1024 -sha1 -nodes -keyout /dev/null -days 3650 -subj "/CN=generated-rsa1024.test"
openssl req -x509 -newkey ed25519 -nodes -keyout /dev/null -days 3650 -subj "/CN=generated-ed25519.test"
openssl req -x509 -newkey ML-DSA-65 -nodes -keyout /dev/null -days 3650 -subj "/CN=generated-mldsa65.test"
```

## Handshakes (`handshakes.json`)

What Node.js 24.22.1 (OpenSSL 3.5) reported for one connection to port 443
with default settings and `rejectUnauthorized: false`: `getProtocol()`,
`getCipher().standardName`, `getEphemeralKeyInfo()` (`name`, `type` and `size`),
`authorized` and `authorizationError`. `static-rsa.badssl.com` uses RSA key
transport, so Node.js reports no key exchange group. `dh2048.badssl.com`
uses finite-field Diffie-Hellman, which Node.js reports with a size but no name.
