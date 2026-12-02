# Am I Quantum Ready?

Check if your digital footprint is ready for quantum computers.

The site reads public data about your online accounts, identifies the cryptographic algorithms in use, and tells you which ones a future quantum computer could break. Working checks: **GitHub** and **GitLab.com** (public SSH and GPG keys of any user), **email** (the PGP key published on keys.openpgp.org), **domains** (DNSSEC signing algorithms, via Google Public DNS), and **your browser** (whether its HTTPS connections use post-quantum key exchange, via Cloudflare Research's public test endpoint).

Live site: https://amiquantumready.org

## Principles

- No accounts, no OAuth, no database, no cookies. Page views are counted with cookieless Vercel Web Analytics, and the checked username or domain is removed before anything is sent (see `src/pages/privacy.astro`).
- Scans run in the visitor's browser against public APIs. No server sees or stores results.
- Only real data. If a scan fails, no report is shown.
- "Quantum-vulnerable" is never presented as "broken", and no account is ever called quantum-safe.

## How keys are rated

| Rating | Meaning | Examples |
| --- | --- | --- |
| High | Weak or deprecated today | DSA, RSA below 2048 bits (no longer approved by NIST for new signatures) |
| Moderate | Not broken today; a large future quantum computer could break it | RSA 2048+, ECDSA, Ed25519 (including security keys) |
| Informational | Context, no action needed now | Unknown key types, hardware keys, post-quantum key exchange note |
| No findings | Nothing to assess | Account has no public SSH keys |

Facts about each host (minimum RSA size, post-quantum key exchange, settings path) live in `src/lib/platforms.ts` with their sources. For example, RSA keys from 2048 to 3071 bits get an extra note on GitHub, which requires at least 3072 bits for new RSA keys (since October 14, 2026). Expired keys (GitLab) are listed but not rated.

## Development

Requires Node.js 22.23.4 or later.

```sh
npm install
npm run dev     # http://localhost:4321
npm test        # unit tests (parser, assessor, username validation)
npm run check   # type check
npm run build   # static site in dist/
```

## Project layout

```
src/
  config/site.ts        Name, tagline, description, domain
  data/services.ts      Service registry (cards, search picker, placeholder pages)
  data/awareness.ts     Dated notice and CIRG info. Update these here.
  data/guide.ts         Questions and answers, algorithm table. Source for the visible text and the FAQPage JSON-LD.
  lib/ssh/parse.ts      OpenSSH public key parser and SHA-256 fingerprint
  lib/assess.ts         Severity rules, findings and recommendations (pure)
  lib/platforms.ts      Verified facts per code host, with sources
  lib/scan.ts           Shared account scan shape and HTTP error handling
  lib/github.ts         GitHub REST API client (3 requests per check)
  lib/gitlab.ts         gitlab.com REST API client (2 requests per check)
  components/AccountCheck.astro  Check page shared by code hosts
  scripts/account-report.ts     Renders the report in the browser
  pages/check/github.astro      GitHub check
  pages/check/gitlab.astro      GitLab check
  pages/check/[service].astro  "Coming soon" page for every other service
  pages/privacy.astro          Privacy policy. Update it when the site sends data anywhere new.
  layouts/Layout.astro         Shared layout, including Vercel Web Analytics and its URL filter
test/                   Vitest tests with ssh-keygen fixtures
design/                 Source for public/og-image.png (the link preview image)
```

## Adding a service

1. Add an entry to `src/data/services.ts` with `status: "coming-soon"`. A card, a search option and a placeholder page appear automatically.
2. When the check works, add `src/pages/check/<id>.astro` and set `status: "available"`.

## Renaming or moving the site

The name and domain appear in several places:

- `src/config/site.ts`
- `astro.config.mjs` (`site`)
- `public/robots.txt` (sitemap URL)
- `public/site.webmanifest`
- `design/og-image.html` (then re-render `public/og-image.png` at 1200x630)

## Deployment and search engines

- The site is static (output in `dist/`) and runs on Vercel, which deploys every push to `main`.
- Vercel Web Analytics counts page views without cookies. It is turned on in the Vercel dashboard and loaded by `<Analytics />` in `src/layouts/Layout.astro`. A `beforeSend` filter removes the query string, so the checked username or domain never reaches Vercel. The same filter sends nothing when the visitor opted out on `/privacy/` (`localStorage["analytics-opt-out"]`) or the browser sends Global Privacy Control. Don't add custom events that carry personal data.
- Submit `https://amiquantumready.org/sitemap-index.xml` in Google Search Console and Bing Webmaster Tools.
- IndexNow (Bing, Yandex, Naver and others) is notified automatically: `.github/workflows/indexnow.yml` runs `npm run indexnow` when Vercel reports a successful deploy of `main`. You can also run it from the Actions tab, or locally with `npm run indexnow` (`-- --dry-run` shows what it sends). The key file is `public/<key>.txt`.
- Check the link preview with a social card validator.

## Stay informed

Follow the [Cryptography Incident Review Group (CIRG)](https://cirg.org/) for verified news on cryptanalysis.
