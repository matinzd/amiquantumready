# Am I Quantum Ready?

Check if your digital footprint is ready for quantum computers.

The site reads public data about your online accounts, identifies the cryptographic algorithms in use, and tells you which ones a future quantum computer could break. Working checks: **GitHub** and **GitLab.com** (public SSH and GPG keys of any user), **email** (the PGP key published on keys.openpgp.org), **domains** (DNSSEC signing algorithms, via Google Public DNS), **websites** (TLS key exchange and certificate chain, from one connection by our server function), **SSH servers** (key exchange, host key, cipher and MAC algorithms a server offers on port 22, read by our server function), and **your browser** (whether its HTTPS connections use post-quantum key exchange, via Cloudflare Research's public test endpoint).

Live site: https://amiquantumready.org

## Principles

- No accounts, no OAuth, no database, no cookies. Page views are counted with cookieless Vercel Web Analytics, and the checked username or domain is removed before anything is sent (see `src/pages/privacy.astro`).
- Most checks run in the visitor's browser against public APIs, and no server of ours sees them. The website and SSH server checks run on a server function, because browsers cannot open raw TLS or SSH connections. That function receives only the hostname, connects to it once, returns the result, stores nothing and does not log the hostname.
- Only real data. If a scan fails, no report is shown.
- "Quantum-vulnerable" is never presented as "broken", and no account is ever called quantum-safe.

## How keys are rated

| Rating | Meaning | Examples |
| --- | --- | --- |
| High | Weak or deprecated today | DSA and Elgamal, RSA below 2048 bits (no longer approved by NIST for new signatures), DNSSEC algorithms that IANA says must not be used for signing, certificates signed with SHA-1 (NIST SP 800-131A) or MD5 (RFC 6151), an SSH server list (key exchange, host key, cipher or MAC) that offers only weak algorithms (see below) |
| Moderate | Not broken today; a large future quantum computer could break it | RSA 2048+, ECDSA, EdDSA (including security keys), ECDH, classical TLS key exchange (browser and websites), RSA, ECDSA and EdDSA website certificates (for a root, only its key is rated, not its self-signature), an SSH server with only classical key exchange, classical SSH host key algorithms |
| Informational | Context, no action needed now | Unknown key types or algorithm names, expired or revoked keys, the older Kyber draft in TLS, a website on TLS 1.2, a website certificate that does not validate, legacy SSH algorithms offered next to current ones |
| No findings | Nothing to rate, or post-quantum | Account has no public keys, PGP keys that are all post-quantum, ML-KEM key exchange in the browser or on a website, post-quantum hybrid key exchange on an SSH server |

An account, domain, email address or website is rated by its weakest key or setting. An SSH server is rated by its worst finding.

The website check also shows a Chrome status, separate from the quantum rating: from March 15, 2027, Chrome plans to block chains to a Chrome root in which a CA certificate (not the server certificate) has an ECDSA P-256 key ([Chrome Root Program, 2026-12-04](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)). The status is based on the chain our check saw. After that date it says the planned date has passed, because the source describes a plan.

SSH server ratings (`src/lib/ssh/rating.ts`, sources checked 2026-12-04). The client picks one algorithm from each list the server offers, and current clients never pick a legacy one when a better one is offered. So the report rates what a current client gets:

| Server offers | Rating |
| --- | --- |
| A post-quantum hybrid key exchange: `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512` (and `@openssh.com`) | No findings for key exchange |
| Only classical key exchange (Curve25519, ECDH including any `ecdh-sha2-*`, Diffie-Hellman) | Moderate (harvest now, decrypt later) |
| Classical host key algorithms: `rsa-sha2-*`, `ecdsa-sha2-*`, `ssh-ed25519`, `sk-*`, `ssh-rsa`, `ssh-dss` | Moderate (a forgery needs a quantum computer during the connection) |
| Weak or legacy algorithms (tables below) next to acceptable ones in the same list | Informational: "offered for old clients", with a clean-up recommendation |
| Only legacy algorithms in a list, not all of them weak | Informational: current OpenSSH clients may fail to connect |
| Only weak algorithms in a list (key exchange, host key, cipher, or MAC when no AEAD cipher is offered) | High: every client must use one |

One rule decides between weak and legacy. **Weak** means an RFC says MUST NOT, SHOULD NOT or NOT RECOMMENDED, or a primary source calls the algorithm broken, unsafe or weak. **Legacy** means it was only removed or disabled by default, with no such statement.

| Weak algorithm | Source |
| --- | --- |
| `diffie-hellman-group1-sha1`, `diffie-hellman-group-exchange-sha1`, `gss-group1-sha1-*`, `gss-gex-sha1-*`, `gss-group14-sha1-*` | RFC 9142: SHOULD NOT. Section 3: weak methods "are being moved to either deprecated ("SHOULD NOT") or disallowed ("MUST NOT")" |
| `rsa1024-sha1` | RFC 9142: MUST NOT |
| `ssh-rsa` (the SHA-1 signature algorithm name, not the RSA key type) | OpenSSH 8.8: SHA-1 "is cryptographically broken"; RFC 8332 sections 1 ("deficient") and 5.2 ("SHOULD start to disable") |
| `ssh-dss` | OpenSSH 10.0 removed "the weak DSA signature algorithm" |
| `arcfour`, `arcfour128`, `arcfour256` | RFC 8758: MUST NOT |
| `3des-cbc`, `blowfish-cbc`, `cast128-cbc` | OpenSSH 7.4: "64-bit block ciphers are not safe" |
| `none` cipher or MAC | RFC 4253 sections 6.3 and 6.4: NOT RECOMMENDED |

| Legacy algorithm (never above Informational) | Source |
| --- | --- |
| `diffie-hellman-group14-sha1` | RFC 9142 section 4 still lists it as MAY, although section 5 says SHA-1 key exchanges "are to be considered as deprecated"; OpenSSH 8.2 removed it from the default proposal |
| `hmac-md5*`, `hmac-sha1-96*` | OpenSSH 7.2 disabled "MD5-based and truncated HMAC algorithms" by default |
| `hmac-ripemd160*` | OpenSSH 7.6 removed it |

The check reads only the server's KEXINIT message, so it sees which host key algorithms are offered, not the host key itself or its size.

Facts about each host (minimum RSA size, post-quantum key exchange, settings path) live in `src/lib/platforms.ts` with their sources. For example, RSA keys from 2048 to 3071 bits get an extra note on GitHub, which requires at least 3072 bits for new RSA keys (since October 14, 2026). Expired keys (GitLab) are listed but not rated.

## Development

Requires Node.js 24 (`engines` in `package.json`; Vercel uses the same version for the server function).

```sh
npm install
npm run dev     # http://localhost:4321, pages and the /api/ endpoints
npm test        # unit tests (parsers, ratings, API clients with mocked fetch)
npm run check   # type check
npm run build   # static site in dist/client/, Vercel output in .vercel/output/
npm run preview # serves dist/client/ (pages only; `astro preview` does not support the Vercel adapter)
npm run test:e2e      # Playwright, against a production build, with all network mocked
npm run test:e2e:live # Playwright, real checks through `astro dev` (needs network)
```

The first Playwright run needs `npx playwright install chromium`. To run the live suite against a deployment, set `BASE_URL`. For a preview behind Vercel Authentication, also set `VERCEL_OIDC_TOKEN`, for example with `BASE_URL=https://<preview> npx vercel env run -- npm run test:e2e:live`.

To try an endpoint, run `npm run dev` and send the hostname in a JSON body. The URL needs the trailing slash:

```sh
curl -X POST -H 'Content-Type: application/json' -d '{"host":"example.com"}' http://localhost:4321/api/tls/
```

## Server checks and SSRF protection

The website (`/api/tls/`) and SSH server (`/api/ssh/`) checks connect from our server to a host the visitor names. So that nobody can use them to reach private networks, `src/lib/net/` does this for each request:

- Accepts only a bare hostname or a public IP address: no scheme, port, path or user info. IPv4 shorthand such as `0x7f.1` is turned into its dotted form before the check.
- Resolves A and AAAA records and refuses the host if any address is private, loopback, link-local, CGNAT, multicast, reserved, documentation, benchmarking or cloud metadata. IPv4 ranges come from the IANA special-purpose registry. IPv6 allows only global unicast (`2000::/3`) and blocks the special ranges in it, including 6to4 and Teredo. For NAT64 (`64:ff9b::/96`), the embedded IPv4 address is checked.
- Connects to the vetted address, not the name again, so a second DNS answer cannot change the target. The ports are fixed: 443 for TLS and 22 for SSH.
- Stops after 8 seconds in total (DNS, connection and reading). The SSH check reads at most 64 KiB. The TLS check has no byte cap of its own: OpenSSL's limit on the certificate list the server sends (100 kB by default) bounds the handshake.
- Takes the hostname only in a POST body, never logs it, and never puts it in error messages.

Setup, the Vercel Firewall rate limit (20 requests per minute per IP on `/api/`), the commands used and the preview tests are in [`docs/server-checks.md`](docs/server-checks.md).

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
    net/host.ts         Hostname input and error kinds for server checks (also safe in the browser)
    net/guard.ts        Server only: public-address check and DNS resolution (SSRF guard)
    net/connect.ts      Server only: TLS and TCP connections to a vetted address, deadline, byte cap
    net/handler.ts      Server only: request handling shared by the endpoints
    tls/assess.ts       TLS facts shape and website ratings (also safe in the browser)
    tls/cert.ts         Server only: rebuilds the certificate path to the root (sent certificates and trust store) as plain JSON
    tls/check.ts        Server only: website TLS check (one connection)
    ssh/kexinit.ts      SSH identification line and KEXINIT packet parser
    ssh/server.ts       Server only: SSH server check (reads KEXINIT on port 22, then closes)
    ssh/rating.ts       SSH server algorithm ratings, findings and recommendations (also safe in the browser)
    seo.ts              Schema.org JSON-LD graph builders, RSS 2.0 XML and llms.txt
  scripts/              Browser code that runs a check and renders its report
    ui.ts               Shared report building blocks
    account-report.ts   GitHub and GitLab (SSH and GPG keys)
    email-report.ts, domain-report.ts, browser-report.ts, tls-report.ts, ssh-server-report.ts
  components/           AccountCheck (page shared by code hosts), Breadcrumbs,
                        SearchForm, ServiceCard, FaqSection, Notice, Logo,
                        NoScriptNote (shown on check pages without JavaScript)
  pages/check/<id>.astro       One page per available check
  pages/check/[service].astro  "Coming soon" page for every other service
  pages/api/tls.ts, ssh.ts     POST endpoints for the server checks, rendered on demand
  pages/news/index.astro       Post-quantum news index (items from data/awareness.ts). The newest one shows on the homepage.
  pages/news/[id].astro        Individual post-quantum news article pages (with NewsArticle JSON-LD)
  pages/rss.xml.ts             Static RSS 2.0 feed for post-quantum news
  pages/llms.txt.ts            Static llms.txt directory generated from site data
  pages/privacy.astro          Privacy policy. Update it when the site sends data anywhere new.
  layouts/Layout.astro         Shared layout, SEO tags, header menu, Vercel Web Analytics and its URL filter
test/                   Vitest tests. Fixtures come from real tools (ssh-keygen,
                        GnuPG 2.5), real DNS answers, real TLS chains and real SSH KEXINIT packets.
e2e/                    Playwright tests. e2e/fixtures.ts builds the endpoint responses from
                        test/fixtures/ with the site's own parsers. e2e/live/ makes real checks.
scripts/indexnow.mjs    Sends the sitemap URLs to IndexNow
scripts/preview.mjs     Serves the static build locally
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

- The pages are static (output in `dist/client/`) and run on Vercel, which deploys every push to `main`. The two endpoints in `src/pages/api/` run as one Vercel function (`export const prerender = false`).
- Vercel Web Analytics counts page views without cookies. It is turned on in the Vercel dashboard and loaded by `<Analytics />` in `src/layouts/Layout.astro`. Check pages keep the checked value in the URL fragment (`#q=`), which browsers never send to a server or in a Referer header. Old `?q=` links still work: the page moves the value to the fragment with `history.replaceState` before the check runs, but the request for such a link already contained it. A `beforeSend` filter removes the fragment and the query string, so the checked value never reaches Vercel's analytics. The same filter sends nothing when the visitor opted out on `/privacy/` (`localStorage["analytics-opt-out"]`) or the browser sends Global Privacy Control. Don't add custom events that carry personal data.
- Submit `https://amiquantumready.org/sitemap-index.xml` in Google Search Console and Bing Webmaster Tools.
- IndexNow (Bing, Yandex, Naver and others) is notified automatically: `.github/workflows/indexnow.yml` runs `npm run indexnow` when Vercel reports a successful deploy of `main`. You can also run it from the Actions tab, or locally with `npm run indexnow` (`-- --dry-run` shows what it sends). The key file is `public/<key>.txt`.
- Check the link preview with a social card validator.

## Stay informed

Follow the [Cryptography Incident Review Group (CIRG)](https://cirg.org/) for verified news on cryptanalysis.
