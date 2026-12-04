// Service registry. To add a service: add an entry here. To make it work:
// set status to "available" and add a page at src/pages/check/<id>.astro.

import { GITHUB_LOGO, GITLAB_LOGO, type Logo } from "./logos";
// Every "coming-soon" entry gets a placeholder page automatically.

export type ServiceStatus = "available" | "coming-soon";

export interface Service {
  id: string;
  name: string;
  description: string;
  status: ServiceStatus;
  /** What the user types in the search box. */
  inputLabel: string;
  placeholder: string;
  /** What a scan will look at. */
  checks: string[];
  /** SVG path data for a 24x24 outline icon. */
  icon: string;
  /** True when the check needs no input, so it is left out of the search box. */
  noInput?: boolean;
  /** Brand mark shown instead of `icon` for a named platform. */
  logo?: Logo;
}

export const SERVICES: Service[] = [
  {
    id: "github",
    name: "GitHub",
    description: "Check the public SSH and GPG keys on a GitHub account.",
    status: "available",
    inputLabel: "GitHub username",
    placeholder: "octocat",
    checks: ["Public SSH authentication and signing keys", "Public GPG keys (used to sign commits)", "Algorithms and RSA key sizes"],
    icon: "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6Zm0 0a9 9 0 0 1-9 9m-3 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z",
    logo: GITHUB_LOGO,
  },
  {
    id: "gitlab",
    name: "GitLab",
    description: "Check the public SSH and GPG keys on a GitLab.com account.",
    status: "available",
    inputLabel: "GitLab username",
    placeholder: "your-username",
    checks: ["Public SSH keys on gitlab.com, and whether each is used to sign in, to sign commits, or both", "Public GPG keys (used to sign commits)", "Algorithms, RSA key sizes and expired keys"],
    icon: "M18 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM6 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6Zm0 0v12m0-12a9 9 0 0 0 9 9",
    logo: GITLAB_LOGO,
  },
  {
    id: "browser",
    name: "Your browser",
    description: "Check if your browser uses post-quantum encryption.",
    status: "available",
    noInput: true,
    inputLabel: "",
    placeholder: "",
    checks: ["TLS key exchange of your own connection", "TLS and HTTP version"],
    icon: "M3 5h18a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1Zm-1 4h20M5.5 7h.01M8 7h.01",
  },
  {
    id: "domain",
    name: "Domains (DNSSEC)",
    description: "Check which algorithms sign a domain's DNS records.",
    status: "available",
    inputLabel: "Domain",
    placeholder: "example.com",
    checks: ["DNSSEC signing keys, algorithms and RSA key sizes", "Whether DNSSEC is enabled and validates", "The algorithms of the parent zones (TLD and root)"],
    icon: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Zm0 0c2.5-2.5 3.75-5.5 3.75-9S14.5 5.5 12 3m0 18c-2.5-2.5-3.75-5.5-3.75-9S9.5 5.5 12 3M3.5 9h17m-17 6h17",
  },
  {
    id: "email",
    name: "Email (PGP keys)",
    description: "Check the PGP key published for an email address.",
    status: "available",
    inputLabel: "Email address",
    placeholder: "you@example.com",
    checks: ["The OpenPGP key published for this address on keys.openpgp.org", "Algorithms and key sizes of the primary key and each subkey"],
    icon: "M3 6h18v12H3V6Zm0 0 9 7 9-7",
  },
  {
    id: "websites",
    name: "Websites (TLS)",
    description: "Check a website's HTTPS key exchange and certificate.",
    status: "available",
    inputLabel: "Hostname",
    placeholder: "example.com",
    checks: ["The TLS key exchange the server chooses, and whether it is post-quantum", "Key types, sizes and signature algorithms of the certificate chain", "TLS version and cipher suite"],
    icon: "M7 11V8a5 5 0 0 1 10 0v3M6 11h12a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1Zm6 4v2",
  },
  {
    id: "ssh-servers",
    name: "SSH servers",
    description: "Check which key exchange and host key algorithms a server offers.",
    status: "available",
    inputLabel: "Host",
    placeholder: "ssh.example.com",
    checks: [
      "Post-quantum hybrid key exchange (mlkem768x25519-sha256, sntrup761x25519-sha512)",
      "Host key algorithms the server offers",
      "Legacy key exchange methods, ciphers and MACs",
    ],
    icon: "M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1Zm3 5 3 2-3 2m5 0h5",
  },
  {
    id: "other",
    name: "Other services",
    description: "Package registries, VPNs and more.",
    status: "coming-soon",
    inputLabel: "Account or host",
    placeholder: "",
    checks: ["Public keys on other code hosts", "Signing keys on package registries", "VPN and remote access endpoints"],
    icon: "M12 5v14m-7-7h14",
  },
];

export const serviceHref = (s: Service) => `/check/${s.id}/`;
