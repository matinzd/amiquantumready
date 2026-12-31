# Am I Quantum Ready?

Check if your digital footprint is ready for quantum computers.

The site reads public data about your accounts and services, finds the cryptographic algorithms they use, and tells you which ones a future quantum computer could break.

Live site: https://amiquantumready.org

## What it checks

- **GitHub and GitLab.com:** public SSH and GPG keys of any user
- **Email:** the PGP key published on keys.openpgp.org
- **Domains:** DNSSEC signing algorithms
- **Websites:** TLS key exchange and certificate chain, including Chrome's planned P-256 CA distrust
- **SSH servers:** key exchange, host key, cipher and MAC algorithms offered on port 22
- **Your browser:** whether its HTTPS connections use post-quantum key exchange

## Principles

- No accounts, no database, no cookies, and results are never stored.
- Most checks run in your browser. The website and SSH server checks run on a server function, because browsers cannot open raw TLS or SSH connections. It does not store or log the hostname.
- Only real data. If a check fails, no report is shown.
- "Quantum-vulnerable" never means "broken", and nothing is ever called quantum-safe.

## Ratings

| Rating | Meaning |
| --- | --- |
| High | Weak or deprecated today, or named by the U.S. government for accelerated replacement (P-256, Ed25519 and other curves except P-384 and P-521), with a cited source |
| Moderate | Not broken today; a large future quantum computer could break it |
| Informational | Context, no action needed now |
| No findings | Nothing to rate, or post-quantum |

The full rules and their sources are in [docs/architecture.md](docs/architecture.md#how-results-are-rated).

## Quick start

Requires Node.js 24.

```sh
npm install
npm run dev   # http://localhost:4321
npm test
```

## Documentation

- [Architecture](docs/architecture.md): where each check runs, privacy design, SSRF protection, rating rules, project layout
- [Development](docs/development.md): commands, tests, adding a service, deployment
- [Server checks](docs/server-checks.md): the server function's setup, firewall rule and preview tests

## Stay informed

Follow the [Cryptography Incident Review Group (CIRG)](https://cirg.org/) for verified news on cryptanalysis.
