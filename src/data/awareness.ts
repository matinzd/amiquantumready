// Time-sensitive notices. Update the date and text here when the situation changes.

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

// Summary of CIRG statement 1 (https://cirg.org/statements/1/). Keep it close to the source.
export const NOTICE = {
  updated: "2026-12-01",
  badge: "Expert review",
  title: "CIRG's first statement: no practical break",
  body: [
    "On November 30, 2026, the CIRG published its first statement. It reviews results that Anthropic shared about lattice cryptography, the mathematics behind the post-quantum standards ML-KEM and ML-DSA. The main result is a quantum attack on some structured (module) lattice problems. Applied to the current standards, it needs vastly more computation than the best earlier attacks, which were already far out of reach. CIRG calls its scale “galactic”.",
    "CIRG recommends continuing the move to post-quantum cryptography, because existing systems can be broken with far fewer quantum resources than this attack needs. It also advises choosing the highest security level each application can support, combining schemes in hybrids, and building systems so that a scheme can be replaced quickly. CIRG expects the attack to be improved, so this is an initial assessment.",
    "The statement does not report a break of 2048-bit RSA. We still found no published evidence for that claim from social media. Treat it as unverified.",
  ],
  source: { label: "Read the full statement", url: CIRG.statement.url },
};
