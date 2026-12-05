// Time-sensitive news. Add new items to the top of NEWS, and update an item's text when the situation changes.
// Each item must cite a primary source (the organization that made the decision), not news coverage.

export const CIRG = {
  name: "Cryptography Incident Review Group (CIRG)",
  url: "https://cirg.org/",
  // CIRG's own words, from cirg.org.
  description:
    "A group of cryptographers aiming to review and help navigate cryptanalytic advances. They advise on how to disclose a break, communicate with those affected, and plan for cryptographic resilience.",
  status:
    "Their first statement, published on November 30, 2026, assesses Anthropic's findings on lattice cryptography. Check the site for verified updates instead of relying on social media.",
  statement: {
    title: "Initial Assessment of Anthropic's Findings on Lattice Cryptography",
    url: "https://cirg.org/statements/1/",
    published: "2026-11-30",
  },
};

export interface NewsItem {
  /** Slug for /news/<id>/. Do not change it after publishing, because links point to it. */
  id: string;
  /** Date of the event (YYYY-MM-DD). */
  date: string;
  /** Date we last changed the text, if after `date`. */
  updated?: string;
  badge: string;
  title: string;
  /** Shorter title for `<title>` and social previews when `title` is long. */
  seoTitle?: string;
  /** Concise meta description (~150 chars) for search results and social cards. */
  description: string;
  /** Topic keywords for NewsArticle structured data. */
  keywords?: string[];
  /** Service IDs from `src/data/services.ts` relevant to this news item. */
  relatedChecks?: string[];
  /** The first paragraph is the summary shown on the homepage and news index. */
  body: string[];
  /** The key facts, shown in short on /news/ and as "At a glance" on the item's page. */
  brief: { what: string; who: string; todo: string };
  /** The date by which readers must act (YYYY-MM-DD), if there is one. Shown with the days left. */
  actionBy?: string;
  /**
   * Optional shell command for readers to check themselves: text before it, numbered steps after it, and its limits.
   * `service` is the ID of a check on this site that does the same, shown first.
   */
  check?: { service?: string; intro: string; command: string; steps: string[]; limits?: string };
  source: { label: string; url: string };
}

// Newest first.
export const NEWS: NewsItem[] = [
  // Summary of https://blog.google/security/keeping-https-connections-safe-in-chrome/. Keep it close to the source.
  {
    id: "chrome-p256-ca-distrust",
    date: "2026-12-03",
    badge: "Browser change",
    title: "Chrome plans to stop trusting P-256 certificate authorities on March 15, 2027",
    seoTitle: "Chrome to distrust P-256 CAs on March 15, 2027",
    description:
      "Chrome intends to stop trusting ECDSA P-256 certificate authority keys on March 15, 2027. Learn what is affected and how to check your chain with OpenSSL.",
    keywords: [
      "Chrome",
      "P-256",
      "ECDSA",
      "certificate authority",
      "HTTPS",
      "post-quantum cryptography",
      "Merkle Tree Certificates",
      "OpenSSL",
    ],
    relatedChecks: ["websites", "browser", "domain"],
    actionBy: "2027-03-15",
    brief: {
      what: "Chrome stops trusting certificate authority (CA) keys that use ECDSA P-256.",
      who: "Websites whose certificate chains to a P-256 CA. The rule is about the CA keys in the chain, not your server's own key.",
      todo: "If a CA in your chain uses P-256, ask your CA or hosting provider for a replacement certificate.",
    },
    body: [
      "On December 3, 2026, the Chrome Security Team announced that, as of March 15, 2027, Chrome intends to stop trusting certificate authority (CA) keys that use ECDSA P-256. A website whose certificate chains to a P-256 CA will need a new certificate to stay trusted by default in Chrome.",
      "The rule is about the CA keys in the chain, not your server's own key. Google still strongly recommends that website operators also move their own server keys away from P-256, and use hybrid post-quantum key exchange (X25519MLKEM768). Google does not give a reason for the change. It says that it wants to move the web to post-quantum cryptography faster, “to reflect increased urgency”. The post does not name the Chrome versions or platforms.",
      "If a CA in your chain uses a P-256 key, ask your CA or hosting provider for a replacement certificate before March 15, 2027. The new certificate must come from a CA that does not use a P-256 key, ideally one that is CNSA 1.0 compliant. Google says it has contacted all CAs with affected keys.",
      "This change does not make certificates post-quantum. For that, Google says the web needs Merkle Tree Certificates (MTCs). Chrome will support them, and Google is working with CAs to make them available very early in 2027.",
    ],
    check: {
      service: "websites",
      intro: "To check by hand, run this command with OpenSSL 3.0 or later. Replace example.com with your domain.",
      command:
        "openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null | grep -E '^ *[0-9]+ s:|a:PKEY'",
      steps: [
        "Each line that starts with a number is one certificate. Certificate 0 is your own. Certificates 1 and higher are CAs.",
        "If an a:PKEY line under a CA shows prime256v1 (or 256 bit with an EC key), that CA uses P-256.",
      ],
      limits:
        "The command shows only the certificates your server sends. It usually does not show the root CA, and Chrome can build a different chain. If you are not sure, ask your CA. The openssl on macOS is LibreSSL, which does not show key types; install OpenSSL, for example with Homebrew. Our website check reads the chain your server sends and flags P-256 CA keys.",
    },
    source: { label: "Read Google's announcement", url: "https://blog.google/security/keeping-https-connections-safe-in-chrome/" },
  },
  // Summary of NSA Cybersecurity Advisory PP-26-4956. Keep it close to the source.
  {
    id: "nsa-immediate-actions-pqc",
    date: "2026-12-01",
    badge: "Government advisory",
    title: "NSA publishes immediate actions to push toward post-quantum cryptography",
    seoTitle: "NSA advisory: immediate actions for PQC (PP-26-4956)",
    description:
      "NSA advisory PP-26-4956 outlines immediate steps toward CNSA 2.0 and post-quantum cryptography: inventory keys, move to TLS 1.3 and upgrade PKI.",
    keywords: [
      "NSA",
      "PP-26-4956",
      "CNSA 2.0",
      "post-quantum cryptography",
      "TLS 1.3",
      "cryptographic inventory",
      "PKI",
      "cybersecurity advisory",
    ],
    relatedChecks: ["websites", "ssh-servers", "github", "gitlab", "domain", "browser"],
    brief: {
      what: "NSA advisory PP-26-4956 lists immediate steps toward CNSA 2.0 and post-quantum cryptography.",
      who: "Owners, operators and vendors of National Security Systems, the Defense Industrial Base and critical infrastructure. The first step applies to everyone.",
      todo: "Make an inventory of where you use public-key cryptography, and move TLS services to TLS 1.3.",
    },
    body: [
      "In December 2026, the U.S. National Security Agency (NSA) released Cybersecurity Advisory PP-26-4956, “Immediate Actions to Push Toward Post-Quantum.” Aimed at owners, operators and vendors of National Security Systems, the Defense Industrial Base and critical infrastructure, it urges organizations to accelerate their transition toward the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0).",
      "The advisory focuses on practical steps that reduce risk while full post-quantum migrations are built out: inventory where public-key cryptography is used across TLS, IPsec, SSH, PKI, code signing and Wi-Fi; flag deprecated or non-CNSA 2.0 algorithms; move TLS services to TLS 1.3 with approved profiles; and stand up quantum-resistant roots of trust and certificate authorities.",
      "It also calls for updating software and firmware where possible, prioritizing quantum-resistant firmware signatures and hardware roots of trust in new acquisitions, building cryptographic agility into new systems, and isolating or containing legacy equipment that cannot be upgraded.",
      "Even if you do not run National Security Systems, the first step is the same: inventory the public keys and protocols you already expose. You can use the checks on this site to audit your public GitHub and GitLab SSH and GPG keys, email PGP keys, domain DNSSEC, website TLS, SSH servers and your browser's TLS key exchange.",
    ],
    source: {
      label: "Read the NSA Cybersecurity Advisory (PDF)",
      url: "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF",
    },
  },
  // Summary of CIRG statement 1 (https://cirg.org/statements/1/). Keep it close to the source.
  {
    id: "cirg-statement-1",
    date: "2026-11-30",
    updated: "2026-12-01",
    badge: "Expert review",
    title: "CIRG's first statement: no practical break",
    seoTitle: "CIRG statement 1: no practical break of lattice PQC",
    description:
      "CIRG's initial assessment of Anthropic's lattice cryptography findings: no practical break of ML-KEM or ML-DSA, and no verified break of 2048-bit RSA.",
    keywords: [
      "CIRG",
      "lattice cryptography",
      "ML-KEM",
      "ML-DSA",
      "post-quantum cryptography",
      "Anthropic",
      "RSA-2048",
    ],
    relatedChecks: ["github", "browser", "email"],
    brief: {
      what: "CIRG found no practical break of ML-KEM or ML-DSA in Anthropic's lattice results, and no verified break of 2048-bit RSA.",
      who: "Anyone who uses or plans post-quantum cryptography.",
      todo: "Continue the move to post-quantum cryptography. Use the highest security level you can, and hybrids.",
    },
    body: [
      "On November 30, 2026, the CIRG published its first statement. It reviews results that Anthropic shared about lattice cryptography, the mathematics behind the post-quantum standards ML-KEM and ML-DSA. The main result is a quantum attack on some structured (module) lattice problems. Applied to the current standards, it needs vastly more computation than the best earlier attacks, which were already far out of reach. CIRG calls its scale “galactic”.",
      "CIRG recommends continuing the move to post-quantum cryptography, because existing systems can be broken with far fewer quantum resources than this attack needs. It also advises choosing the highest security level each application can support, combining schemes in hybrids, and building systems so that a scheme can be replaced quickly. CIRG expects the attack to be improved, so this is an initial assessment.",
      "The statement does not report a break of 2048-bit RSA. We still found no published evidence for that claim from social media. Treat it as unverified.",
    ],
    source: { label: "Read the full statement", url: CIRG.statement.url },
  },
];

export const newsHref = (item: NewsItem): string => `/news/${item.id}/`;

/** Most recent `updated` or `date` across all news items (YYYY-MM-DD). */
export function latestNewsDate(items: NewsItem[] = NEWS): string {
  return items.reduce((latest, item) => {
    const d = item.updated ?? item.date;
    return d > latest ? d : latest;
  }, "");
}

/** The short month of a YYYY-MM-DD date, such as "Dec". */
export const shortMonth = (iso: string): string =>
  new Date(iso + "T00:00:00Z").toLocaleDateString("en-US", { month: "short", timeZone: "UTC" });

/** Formats a YYYY-MM-DD date as "December 3, 2026". */
export function formatDate(iso: string): string {
  return new Date(iso + "T00:00:00Z").toLocaleDateString("en-US", {
    year: "numeric",
    month: "long",
    day: "numeric",
    timeZone: "UTC",
  });
}
