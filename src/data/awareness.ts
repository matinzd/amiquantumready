// Time-sensitive notices. Update the date and text here when the situation changes.

export const RUMOR_NOTICE = {
  updated: "2026-11-30",
  title: "About the RSA-2048 rumors",
  body: [
    "Posts on social media claim that a frontier AI lab has broken 2048-bit RSA. As of the date above, we found no published paper, proof or factored key that supports this claim. Treat it as unverified.",
    "The rumor is about AI-assisted cryptanalysis, not quantum computers. Either way, it is a good reminder: RSA, ECDSA and Ed25519 are all expected to fall to a large quantum computer one day, so it helps to know where you use them.",
  ],
};

export const CIRG = {
  name: "Cryptography Incident Review Group (CIRG)",
  url: "https://cirg.org/",
  // CIRG's own words, from cirg.org.
  description:
    "A group of cryptographers aiming to review and help navigate cryptanalytic advances. They advise on how to disclose a break, communicate with those affected, and plan for cryptographic resilience.",
  status: "Their first statement is listed as forthcoming. Check the site for verified updates instead of relying on social media.",
};
