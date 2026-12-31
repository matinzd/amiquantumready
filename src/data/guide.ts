// Explanatory copy: questions and answers, and the algorithm reference table.
// The visible text and the FAQPage structured data both come from this file,
// so they always match. Every statement must agree with what src/lib/* does.

import type { Severity } from "../lib/assess";
import { GITHUB, GITLAB, type Platform } from "../lib/platforms";

export interface Faq {
  q: string;
  /** Plain text, no markup. */
  a: string;
}

const accountFaqs = (p: Platform): Faq[] => [
  {
    q: `How do I test ${p.name} SSH keys for post-quantum readiness?`,
    a: `Enter a ${p.name} username in the search box. Your browser reads the account's public SSH and GPG keys from the ${p.name} API, and the report names each algorithm and key size with a rating. The check is free and needs no sign-in.`,
  },
  {
    q: `Which ${p.name} SSH keys are quantum-vulnerable?`,
    a: `All of them. A large future quantum computer could break RSA, ECDSA and Ed25519 keys, and as of ${p.checked}, ${p.name} accepts no post-quantum SSH key type. Ed25519 and ECDSA P-256 keys, including security keys, get a High rating, because on December 30, 2026 the U.S. government named these curves for accelerated replacement. DSA keys and RSA keys below 2048 bits are weak today and also get a High rating. RSA keys of 2048 bits or more and ECDSA P-384 keys get a Moderate rating.`,
  },
  {
    q: `Does ${p.name} use post-quantum cryptography for SSH?`,
    a: `Yes, for the connection. As of ${p.checked}, ${p.host} supports post-quantum hybrid key exchange (${p.pqKex.join(" and ")}), which protects recorded sessions from later decryption. The keys that sign you in are still quantum-vulnerable.`,
  },
];

export const FAQS = {
  home: [
    {
      q: "What does Am I Quantum Ready check?",
      a: "It checks the public SSH and GPG keys on a GitHub or GitLab.com account, the PGP key published for an email address, the DNSSEC keys of a domain, the TLS key exchange and certificates of a website, the algorithms an SSH server offers, and the TLS key exchange of your browser. For each key, it names the algorithm and key size and rates the quantum risk. The tool is free and needs no sign-in.",
    },
    {
      q: "How do I check if my domain is quantum ready?",
      a: "Use the checks for each part of the domain. The domain check lists the keys that sign its DNS records (DNSSEC), with each algorithm and RSA key size, and shows whether DNSSEC validates. The website check shows whether its HTTPS server uses post-quantum key exchange and rates its certificate chain. The SSH server check rates the algorithms its SSH server offers.",
    },
    {
      q: "How do I test GitHub SSH keys for post-quantum readiness?",
      a: `Enter a GitHub username in the GitHub check. It reads the account's public SSH and GPG keys from the GitHub API and rates RSA, ECDSA, Ed25519 and DSA keys. As of ${GITHUB.checked}, GitHub accepts no post-quantum SSH key type, so every SSH key it shows is quantum-vulnerable. Ed25519 and ECDSA P-256 keys get a High rating, because the U.S. government named them for accelerated replacement on December 30, 2026.`,
    },
    {
      q: "Are my checks private?",
      a: "Most checks run in your browser. Your browser asks the public service directly (GitHub, GitLab, Google Public DNS, keys.openpgp.org or Cloudflare), so that service sees the username, domain or email address you check, and our server does not. The website and SSH server checks run on our server, because browsers cannot open TLS or SSH connections. Our server receives only the hostname, connects to it once and sends back the result. It stores nothing and does not log the hostname.",
    },
  ],
  github: accountFaqs(GITHUB),
  gitlab: accountFaqs(GITLAB),
  domain: [
    {
      q: "How do I check if my domain is quantum ready?",
      a: "Enter the domain in the search box. Your browser looks up the domain's DNSSEC keys through Google Public DNS, and the report names each signing algorithm and RSA key size with a rating. This free check covers DNSSEC only. To check the website's HTTPS key exchange and certificate, use the website check.",
    },
    {
      q: "Why are ECDSA P-256 and Ed25519 DNSSEC keys rated High?",
      a: "On December 30, 2026, ODNI, ONCD, the NSA, CISA and NIST said that cryptography based on elliptic curves other than P-384 and P-521, such as P-256 and Ed25519, should move to post-quantum cryptography on an accelerated timeline. That covers DNSSEC algorithms 13 (ECDSA P-256), 15 (Ed25519) and 16 (Ed448). They are not broken today. Until a post-quantum DNSSEC algorithm is standardized, RSA/SHA-256 (algorithm 8) with keys of at least 2048 bits and ECDSA P-384 (algorithm 14) are not on that list.",
    },
    {
      q: "Is there a post-quantum algorithm for DNSSEC?",
      a: "Not a standard one. As of November 2026, the only post-quantum algorithm in IANA's DNSSEC registry is ML-DSA-44 (algorithm 18), and it is experimental. A large future quantum computer could forge RSA, ECDSA and EdDSA signatures.",
    },
    {
      q: "What does it mean if DNSSEC is not enabled?",
      a: "The domain's DNS answers are not signed, so there are no DNSSEC keys to assess. That is not a quantum issue, but attackers who can intercept DNS traffic can forge unsigned answers today.",
    },
  ],
  email: [
    {
      q: "How do I check if my PGP key is quantum ready?",
      a: "Enter the email address in the search box. Your browser looks up the key published for that address on keys.openpgp.org, and the report names the algorithm and key size of the primary key and each subkey with a rating. The check is free and only finds keys whose owner verified the address.",
    },
    {
      q: "Which PGP keys are quantum-vulnerable?",
      a: "A large future quantum computer could break RSA, ECDSA, EdDSA, ECDH and X25519 keys. Encryption keys matter most, because messages encrypted today could be recorded and decrypted later. DSA keys, Elgamal keys and RSA keys below 2048 bits are deprecated and get a High rating. Ed25519, X25519, Ed448, X448, NIST P-256 and Brainpool keys also get a High rating, because on December 30, 2026 the U.S. government named elliptic curves other than P-384 and P-521 for accelerated replacement.",
    },
    {
      q: "Is there post-quantum PGP?",
      a: "Yes. RFC 9980 adds post-quantum algorithms to OpenPGP: ML-KEM for encryption, and ML-DSA and SLH-DSA for signatures. When your OpenPGP software supports it, add an ML-KEM-768+X25519 encryption subkey.",
    },
  ],
  websites: [
    {
      q: "How do I check if a website uses post-quantum encryption?",
      a: "Enter the website's hostname in the search box. Our server opens one TLS connection to it on port 443, offering the post-quantum X25519MLKEM768 key exchange and classic methods. The report shows which key exchange the server chose, the TLS version, and the certificate chain from the root down to the server certificate, with the key and signature of each certificate and a rating for each. The check is free and needs no sign-in.",
    },
    {
      q: "Why are the certificates rated when the key exchange is post-quantum?",
      a: "They protect against different attacks. The key exchange keeps traffic private, and traffic recorded today could be decrypted later if it is classic. The certificate proves the site's identity. A large quantum computer could forge it, but only while that computer exists and runs the attack, so recorded traffic is not at risk from this part. Public certificate authorities do not issue post-quantum certificates yet. RSA, P-384 and P-521 certificate keys get a Moderate rating. ECDSA P-256 and Ed25519 keys get a High rating, because on December 30, 2026 the U.S. government named them for accelerated replacement.",
    },
    {
      q: "Why is the root certificate's signature not rated?",
      a: "Browsers trust a root certificate because it is in their trust store, not because of its signature. RFC 5280 does not include a self-signed root in the path that is checked. So the report rates only the root's public key: a large future quantum computer could work out an RSA, ECDSA or EdDSA root key and sign false certificates with it. A root with an RSA key below 2048 bits gets a High rating. The report also shows whether the server sent the root or our server took it from its trust store (the Mozilla list in Node.js).",
    },
    {
      q: "Will Chrome stop trusting my site in 2027?",
      a: 'It can, if a CA certificate in your chain has an ECDSA P-256 key. In a post on the CCADB public list on December 4, 2026, the Chrome Root Program wrote: "starting at 00:00:00 UTC on March 15, 2027, Chrome plans to block TLS server authentication certificates that chain to a root in the Chrome Root Store if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key." The key of your own server certificate does not count: "A leaf certificate with a P-256 key will continue to work as long as no CA certificate in its chain uses P-256." The website check shows a Chrome status based on the chain it saw, but Chrome builds its own path and can choose a different chain. If your site is affected, ask your certificate authority or hosting provider for a certificate from a chain without P-256 CA keys before that date. Chrome recommends "P-384, or RSA with a modulus of at least 3072 bits." This is a trust deadline, not a quantum break. Separately, the U.S. government named P-256 for accelerated replacement on December 30, 2026, so the check rates every P-256 key in the chain High.',
    },
    {
      q: "What if a website does not use post-quantum key exchange?",
      a: "Our check offered X25519MLKEM768 and the server chose a classic method, such as X25519. Someone who records this traffic today could decrypt it later with a large quantum computer. X25519 and P-256 get a High rating, because the U.S. government named these curves for accelerated replacement on December 30, 2026. The site owner can enable X25519MLKEM768 on the server or CDN. It needs TLS 1.3, and servers built with OpenSSL 3.5 or later offer it by default.",
    },
    {
      q: "Why can the website check not reach a site?",
      a: "The check only connects to port 443, and only to public addresses. A host with only IPv6 addresses cannot be checked yet, because our server cannot reach IPv6. When a host has both, the check uses IPv4. The website and SSH server checks together allow 20 checks per minute from one IP address; after that, wait a minute.",
    },
    {
      q: "Does the website check store the hostname?",
      a: "No. Our server receives the hostname, connects to it once on port 443 and sends back the result. It stores nothing and does not log the hostname. It does not connect to private or reserved addresses, such as a home or company network.",
    },
  ],
  "ssh-servers": [
    {
      q: "How do I check if my SSH server is quantum ready?",
      a: "Enter the server's hostname or public IP address in the search box. Our server connects to port 22, reads the server's first key exchange message and closes the connection, without signing in. The report lists every key exchange, host key, cipher and MAC algorithm the server offers, and marks each one it can rate as post-quantum, quantum-vulnerable or legacy.",
    },
    {
      q: "Which SSH servers support post-quantum key exchange?",
      a: `OpenSSH 9.0 and later offer sntrup761x25519-sha512, a hybrid of NTRU Prime and X25519. OpenSSH 9.9 and later also offer mlkem768x25519-sha256, a hybrid of ML-KEM-768 (FIPS 203) and X25519, which OpenSSH 10.0 and later clients use by default. As of ${GITHUB.checked}, github.com and gitlab.com offer mlkem768x25519-sha256. The client picks the method, so an old client still uses a classic one.`,
    },
    {
      q: "Why are the host keys rated quantum-vulnerable?",
      a: "A large future quantum computer could forge RSA, ECDSA and Ed25519 signatures and so impersonate the server. It would have to do this during the connection, so sessions recorded today are not at risk from the host key. The key exchange protects recorded sessions. Ed25519, Ed448 and ECDSA P-256 host keys, and the classic curve25519 and P-256 key exchanges, get a High rating, because the U.S. government named these curves for accelerated replacement on December 30, 2026.",
    },
    {
      q: "My server still offers ssh-rsa or other legacy algorithms. Is that a problem?",
      a: "Usually not. The client picks from the list the server offers, and current OpenSSH clients do not offer ssh-rsa, ssh-dss, arcfour or SHA-1 key exchange by default, so only old clients could use them. The report rates them Informational and suggests removing them. It rates them High only when a list offers nothing but weak algorithms, because then every client must use one.",
    },
    {
      q: "Why does the report not show my host key size?",
      a: "The check reads only the list of algorithms the server offers, and stops before the key exchange. The server sends its host key later in the key exchange, so the report cannot show the key itself or its size.",
    },
    {
      q: "Why does the check fail for my server?",
      a: "The check only connects to port 22, and only to public addresses. A server on another port, behind a firewall, or on a private network cannot be checked. A host with only IPv6 addresses cannot be checked yet, because our server cannot reach IPv6. When a host has both, the check uses IPv4. The website and SSH server checks together allow 20 checks per minute from one IP address; after that, wait a minute.",
    },
  ],
  browser: [
    {
      q: "How do I check if my browser uses post-quantum encryption?",
      a: "Open this page. Your browser connects to a test server run by Cloudflare Research, and the page reads which TLS key exchange that connection used. The check is free and there is nothing to type.",
    },
    {
      q: "What is X25519MLKEM768?",
      a: "It is a hybrid TLS key exchange that combines X25519, a classic method, with ML-KEM-768, a post-quantum standard (NIST FIPS 203). Traffic recorded today from such a connection should stay private even if a large quantum computer is built later.",
    },
    {
      q: "Which browsers support post-quantum key exchange?",
      a: "Post-quantum key exchange is on by default in Chrome and Edge 131 or later, Firefox 132 or later on desktop and 145 or later on Android, and Safari on iOS 26 and macOS 26. On iPhone and iPad, every browser uses the iOS network stack, so it needs iOS 26. A VPN, company network proxy or antivirus that inspects HTTPS traffic can replace it with a classic connection.",
    },
  ],
} satisfies Record<string, Faq[]>;

/** schema.org FAQPage node built from the same text the page shows. */
export const faqJsonLd = (faqs: Faq[]) => ({
  "@type": "FAQPage",
  mainEntity: faqs.map((f) => ({ "@type": "Question", name: f.q, acceptedAnswer: { "@type": "Answer", text: f.a } })),
});

/** One row per check. Algorithm lists come from src/lib/{assess,openpgp,dnssec,browser,tls/assess}.ts and src/lib/ssh/rating.ts. */
export const ALGORITHM_ROWS = [
  {
    check: "SSH keys on GitHub and GitLab.com",
    href: "/check/github/",
    vulnerable: "RSA, ECDSA, Ed25519, DSA. Ed25519 and ECDSA P-256 are on the U.S. government's accelerated list.",
    postQuantum: `None for keys yet: as of ${GITHUB.checked}, neither host accepts a post-quantum SSH key type. Both protect the connection with hybrid ML-KEM key exchange (mlkem768x25519-sha256, FIPS 203).`,
  },
  {
    check: "GPG keys on GitHub and GitLab.com, and PGP keys for an email address",
    href: "/check/email/",
    vulnerable: "RSA, DSA, Elgamal, ECDSA, EdDSA, ECDH, X25519. Curves other than P-384 and P-521 are on the U.S. government's accelerated list.",
    postQuantum: "RFC 9980: ML-KEM (FIPS 203) for encryption, ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures.",
  },
  {
    check: "DNSSEC signing keys of a domain",
    href: "/check/domain/",
    vulnerable: "RSA, ECDSA, Ed25519, Ed448. ECDSA P-256, Ed25519 and Ed448 are on the U.S. government's accelerated list.",
    postQuantum: "No standard yet. ML-DSA-44 (FIPS 204) is in IANA's registry as algorithm 18, but it is experimental.",
  },
  {
    check: "TLS key exchange and certificates of a website",
    href: "/check/websites/",
    vulnerable: "X25519, ECDHE, DHE and RSA key exchange; RSA, ECDSA and EdDSA certificates. X25519, P-256 and Ed25519 are on the U.S. government's accelerated list.",
    postQuantum: "X25519MLKEM768 for key exchange (FIPS 203). Public certificate authorities do not issue ML-DSA (FIPS 204) certificates yet.",
  },
  {
    check: "SSH servers (key exchange and host keys)",
    href: "/check/ssh-servers/",
    vulnerable: "Classic key exchange (Curve25519, ECDH, Diffie-Hellman), RSA, ECDSA and Ed25519 host keys. Curve25519, P-256 and Ed25519 are on the U.S. government's accelerated list.",
    postQuantum: "Hybrid key exchange: mlkem768x25519-sha256 (ML-KEM-768, FIPS 203) or sntrup761x25519-sha512 (NTRU Prime). For host keys, OpenSSH 10.6 added ssh-mldsa44-ed25519, a hybrid of ML-DSA-44 (FIPS 204) and Ed25519.",
  },
  {
    check: "TLS key exchange of your browser",
    href: "/check/browser/",
    vulnerable: "X25519 and other classic key exchange. X25519 and P-256 are on the U.S. government's accelerated list.",
    postQuantum: "X25519MLKEM768, a hybrid of X25519 and ML-KEM-768 (FIPS 203).",
  },
];

export const NIST_STANDARDS = [
  { id: "FIPS 203", name: "ML-KEM", use: "key exchange and encryption", url: "https://csrc.nist.gov/pubs/fips/203/final" },
  { id: "FIPS 204", name: "ML-DSA", use: "signatures", url: "https://csrc.nist.gov/pubs/fips/204/final" },
  { id: "FIPS 205", name: "SLH-DSA", use: "signatures", url: "https://csrc.nist.gov/pubs/fips/205/final" },
];

/** What each rating means. Shown on /learn/ and next to a report's overall rating. */
export const RATING_TEXT: Record<Severity, string> = {
  high: "Weak or deprecated today, or named by the U.S. government for accelerated replacement. Act now.",
  moderate: "Not broken today, but a future quantum computer could break it.",
  info: "Useful context. No action needed now.",
  none: "Nothing to assess in the data we can see.",
};
