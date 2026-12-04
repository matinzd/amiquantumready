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
| High | Weak or deprecated today | DSA and Elgamal, RSA below 2048 bits (no longer approved by NIST for new signatures), DNSSEC algorithms that IANA says must not be used for signing |
| Moderate | Not broken today; a large future quantum computer could break it | RSA 2048+, ECDSA, EdDSA (including security keys), ECDH, classical TLS key exchange |
| Informational | Context, no action needed now | Unknown key types, expired or revoked keys, the older Kyber draft in TLS |
| No findings | Nothing to rate, or post-quantum | Account has no public keys, PGP keys that are all post-quantum, ML-KEM key exchange in the browser |

An account, domain or email address is rated by its weakest key.

Facts about each host (minimum RSA size, post-quantum key exchange, settings path) live in `src/lib/platforms.ts` with their sources. For example, RSA keys from 2048 to 3071 bits get an extra note on GitHub, which requires at least 3072 bits for new RSA keys (since October 14, 2026). Expired keys (GitLab) are listed but not rated.

## Development

Requires Node.js 22.23.4 or later.

```sh
npm install
npm run dev     # http://localhost:4321
npm test        # unit tests (parsers, ratings, API clients with mocked fetch)
npm run check   # type check
npm run build   # static site in dist/
```

## Project layout

```
src/
  config/site.ts        Name, tagline, description, domain
  data/services.ts      Service registry (cards, search picker, placeholder pages)
  data/awareness.ts     Dated news items and CIRG info. Update these here.
  data/guide.ts         Questions and answers, algorithm table. Source for the visible text and the FAQPage JSON-LD.
  data/logos.ts         GitHub and GitLab marks
  lib/                  Pure logic: no DOM, unit tested
    scan.ts             Shared account scan shape and HTTP error handling
    platforms.ts        Verified facts per code host, with sources
    github.ts           GitHub REST API client (4 requests per check)
    gitlab.ts           gitlab.com REST API client (3 requests per check)
    ssh/parse.ts        OpenSSH public key parser and SHA-256 fingerprint
    assess.ts           SSH key ratings, findings and recommendations
    openpgp.ts          OpenPGP packet parser (v4, v5, v6) and PGP key ratings
    keyserver.ts        keys.openpgp.org lookup by email
    dns.ts              DNS-over-HTTPS lookups (Google Public DNS) and zone walk
    dnssec.ts           DNSKEY parser and DNSSEC ratings
    browser.ts          Cloudflare Research trace endpoint and key exchange rating
    seo.ts              Schema.org JSON-LD graph builders, RSS 2.0 XML and llms.txt
  scripts/              Browser code that runs a check and renders its report
    ui.ts               Shared report building blocks
    account-report.ts   GitHub and GitLab (SSH and GPG keys)
    email-report.ts, domain-report.ts, browser-report.ts
  components/           AccountCheck (page shared by code hosts), Breadcrumbs,
                        SearchForm, ServiceCard, FaqSection, Notice, Logo
  pages/check/<id>.astro       One page per available check
  pages/check/[service].astro  "Coming soon" page for every other service
  pages/news/index.astro       Post-quantum news index (items from data/awareness.ts). The newest one shows on the homepage.
  pages/news/[id].astro        Individual post-quantum news article pages (with NewsArticle JSON-LD)
  pages/rss.xml.ts             Static RSS 2.0 feed for post-quantum news
  pages/llms.txt.ts            Static llms.txt directory generated from site data
  pages/privacy.astro          Privacy policy. Update it when the site sends data anywhere new.
  layouts/Layout.astro         Shared layout, SEO tags, header menu, Vercel Web Analytics and its URL filter
test/                   Vitest tests. Fixtures come from real tools (ssh-keygen,
                        GnuPG 2.5) and real DNS answers.
scripts/indexnow.mjs    Sends the sitemap URLs to IndexNow
design/                 Source for public/og-image.png (the link preview image)
```

## Adding a service

1. Add an entry to `src/data/services.ts` with `status: "coming-soon"`. A card, a search option and a placeholder page appear automatically.
2. Put the parsing and rating logic in `src/lib/` with tests, and the rendering in `src/scripts/`.
3. When the check works, add `src/pages/check/<id>.astro` and set `status: "available"`.
4. Update `src/data/guide.ts`, and `src/pages/privacy.astro` if the check contacts a new service.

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
