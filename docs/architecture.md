# Architecture

How the site is built, where each check runs, and how results are rated. For setup and commands, see [development.md](development.md). For the server function's operations (firewall rule, preview tests), see [server-checks.md](server-checks.md).

## Where each check runs

| Check | Runs in | Data source |
| --- | --- | --- |
| GitHub, GitLab.com | Browser | Public REST APIs: SSH and GPG keys of any user |
| Email | Browser | keys.openpgp.org (verified PGP keys only) |
| Domains | Browser | Google Public DNS over HTTPS (DNSSEC keys) |
| Your browser | Browser | Cloudflare Research trace endpoint (`kex` field) |
| Websites (TLS) | Server function | One TLS connection to port 443 |
| SSH servers | Server function | One TCP connection to port 22: banner and KEXINIT, then close |

Browser checks call public APIs with CORS, so each visitor uses their own rate limits and no server of ours sees the result. Browsers cannot open raw TLS or SSH connections, so the website and SSH server checks run on a Vercel Function. Every page stays static. Only `POST /api/tls/` and `POST /api/ssh/` render on demand (`export const prerender = false` with `@astrojs/vercel`).

Reports are always built in the browser. For the server checks, the function returns only facts (algorithms, keys, chain) and the browser rates them with the same pure code that the tests use.

## Privacy design

- No accounts, OAuth, database or cookies. Results are never stored.
- Check pages keep the checked value in the URL fragment (`#q=`), which browsers never send to a server or in a Referer header. An old `?q=` link still works: the page moves the value to the fragment with `history.replaceState` before the check runs, but the request for that link already contained it.
- The server checks receive the hostname only in a POST body, send no Referer (`referrerPolicy: "no-referrer"`), never log the hostname and never put it in error messages. Responses have `Cache-Control: no-store`.
- Vercel Web Analytics counts page views without cookies. It is loaded by `<Analytics />` in `src/layouts/Layout.astro`. A `beforeSend` filter removes the fragment and the query string, and sends nothing when the visitor opted out on `/privacy/` (`localStorage["analytics-opt-out"]`) or the browser sends Global Privacy Control. Do not add custom events that carry personal data.
- `src/pages/privacy.astro` must change whenever the site sends data somewhere new.

## Server checks and SSRF protection

The server checks connect to a host that the visitor names. So that nobody can use them to reach private networks, `src/lib/net/` does this for each request:

- Accepts only a bare hostname or a public IP address: no scheme, port, path or user info. IPv4 shorthand such as `0x7f.1` is turned into its dotted form before the check.
- Resolves A and AAAA records and refuses the host if any address is private, loopback, link-local, CGNAT, multicast, reserved, documentation, benchmarking or cloud metadata. IPv4 ranges come from the IANA special-purpose registry. IPv6 allows only global unicast (`2000::/3`) and blocks the special ranges in it, including 6to4 and Teredo. For NAT64 (`64:ff9b::/96`), the embedded IPv4 address is checked.
- Connects to the vetted address, not the name again, so a second DNS answer cannot change the target. The ports are fixed: 443 for TLS and 22 for SSH.
- Stops after 8 seconds in total (DNS, connection and reading). The SSH check reads at most 64 KiB. The TLS check has no byte cap of its own: OpenSSL's limit on the certificate list (100 kB by default) bounds the handshake.
- A Vercel Firewall rule allows 20 requests per minute per IP on `/api/`.

Known limit: Vercel Functions have no IPv6 egress, so a host with only IPv6 addresses gets a clear error instead of a report.

## How results are rated

| Rating | Meaning | Examples |
| --- | --- | --- |
| High | Weak or deprecated today, or named for accelerated replacement | Elliptic curves other than P-384 and P-521 (P-256, Curve25519 and Ed25519, Curve448 and Ed448, Brainpool, secp256k1) in keys, certificates, DNSSEC and classic key exchange, per the U.S. government's December 30, 2026 joint statement (see `src/lib/usg.ts`); DSA and Elgamal, RSA below 2048 bits (no longer approved by NIST for new signatures), DNSSEC algorithms that IANA says must not be used for signing, certificates signed with SHA-1 (NIST SP 800-131A) or MD5 (RFC 6151), an SSH server list (key exchange, host key, cipher or MAC) that offers only weak algorithms |
| Moderate | Not broken today; a large future quantum computer could break it | RSA 2048+, ECDSA and ECDH on P-384 and P-521, classical TLS key exchange on other methods (browser and websites), RSA and ECDSA P-384/P-521 website certificates (for a root, only its key is rated, not its self-signature), an SSH server with only classical key exchange, classical SSH host key algorithms |
| Informational | Context, no action needed now | Unknown key types or algorithm names, expired or revoked keys, the older Kyber draft in TLS, a website on TLS 1.2, a website certificate that does not validate, legacy SSH algorithms offered next to current ones |
| No findings | Nothing to rate, or post-quantum | Account has no public keys, PGP keys that are all post-quantum, ML-KEM key exchange in the browser or on a website, post-quantum hybrid key exchange on an SSH server |

An account, domain, email address or website is rated by its weakest key or setting. An SSH server is rated by its worst finding. Every High rating cites a source. "Quantum-vulnerable" is never presented as "broken", and nothing is ever called quantum-safe.

Facts about each code host (minimum RSA size, post-quantum key exchange, settings path) live in `src/lib/platforms.ts` with their sources. For example, RSA keys from 2048 to 3071 bits get an extra note on GitHub, which requires at least 3072 bits for new RSA keys (since October 14, 2026). Expired keys (GitLab) are listed but not rated.

### Website certificates and the Chrome status

The website check rebuilds the certificate path the way OpenSSL does: from the certificates the server sent, with an issuer from the trust store (Node's copy of the Mozilla list) preferred. Each certificate shows whether the server sent it or it came from the trust store. A root's self-signature is not rated, because RFC 5280 section 6.1 treats the trust anchor as an input to path validation.

The check also shows a Chrome status, separate from the quantum rating. From March 15, 2027, Chrome plans to block chains to a Chrome root in which a CA certificate (not the server certificate) has an ECDSA P-256 key ([Chrome Root Program, 2026-12-04](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)). The status is based on the chain our check saw. After that date it says the planned date has passed, because the source describes a plan.

### SSH servers

Rules are in `src/lib/ssh/rating.ts` (sources checked 2026-12-04). The client picks one algorithm from each list the server offers, and current clients never pick a legacy one when a better one is offered. So the report rates what a current client gets:

| Server offers | Rating |
| --- | --- |
| A post-quantum hybrid key exchange: `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `sntrup761x25519-sha512` (and `@openssh.com`) | No findings for key exchange |
| Only classical key exchange (Curve25519, ECDH including any `ecdh-sha2-*`, Diffie-Hellman) | Moderate (harvest now, decrypt later) |
| Classical host key algorithms: `rsa-sha2-*`, `ecdsa-sha2-*`, `ssh-ed25519`, `sk-*`, `ssh-rsa`, `ssh-dss` | Moderate (a forgery needs a quantum computer during the connection) |
| Weak or legacy algorithms next to acceptable ones in the same list | Informational: "offered for old clients", with a clean-up recommendation |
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

## Project layout

```
src/
  config/site.ts        Name, tagline, description, domain
  data/services.ts      Service registry (cards, search picker, placeholder pages)
  content/news/<id>.mdx One file per news item: metadata in the frontmatter, the article in MDX.
                        The file name is the /news/<id>/ slug. See "Adding a news item" below.
  content.config.ts     The news content collection
  data/awareness.ts     News frontmatter schema, ordering and date helpers, and CIRG info
  data/news.ts          getNews() and getNewsEntries(): all news items, newest first (Astro pages only)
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
    news-files.ts       Reads news frontmatter from the files, for astro.config.mjs and unit tests
  scripts/              Browser code that runs a check and renders its report
    ui.ts               Shared report building blocks
    account-report.ts   GitHub and GitLab (SSH and GPG keys)
    email-report.ts, domain-report.ts, browser-report.ts, tls-report.ts, ssh-server-report.ts
  components/           AccountCheck (page shared by code hosts), Breadcrumbs,
                        SearchForm, ServiceCard, FaqSection, Notice, Logo,
                        NoScriptNote (shown on check pages without JavaScript)
  components/news/      Check, Terminal and Limits: components news MDX files can use (and rss/ counterparts for the RSS feed)
  pages/learn.astro            Background for all checks: why it matters, ratings, algorithm table,
                               methodology, FAQ (with FAQPage JSON-LD) and CIRG. The home page links here.
  pages/check/<id>.astro       One page per available check
  pages/check/[service].astro  "Coming soon" page for every other service
  pages/api/tls.ts, ssh.ts     POST endpoints for the server checks, rendered on demand
  pages/news/index.astro       Post-quantum news index (items from content/news/). The newest one shows on the homepage.
  pages/news/[id].astro        Individual post-quantum news article pages (with NewsArticle JSON-LD)
  pages/rss.xml.ts             Static RSS 2.0 feed for post-quantum news, with each article as HTML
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
docs/                   Architecture, development and server check operations
```

## Adding a news item

1. Add `src/content/news/<id>.mdx`. The file name is the URL slug, so do not change it after publishing. Copy the frontmatter of an existing item. The strict schema in `src/data/awareness.ts` checks it at build time: quote valid calendar dates (`"2026-12-03"`), keep `description` between 80 and 160 characters, do not add unknown keys, and cite a primary source with an `https` URL.
2. Write the article in Markdown below the frontmatter. Paragraphs, `###` subheadings, bulleted/numbered lists, blockquotes, inline code, links and emphasis are styled. The `brief` fields stay plain text. Because the body is MDX, escape literal `{` or `<` in prose (or wrap them in backticks), and avoid unescaped `"` inside `command="..."` attributes (use JSX `command={'...'}` if a command contains double quotes).
3. To show readers how to check it themselves, end with a `<Check>` block. You do not need to import it. Indent `<Terminal />` under its list item so the Markdown numbered list stays intact (an unindented block splits the list and restarts the numbering at 1):

   ```mdx
   <Check title="Check your site" service="websites">

   1. Run this command. Replace `example.com` with your domain.

      <Terminal command="openssl s_client -connect example.com:443" />

   2. Read the output.

   <Limits>

   What the command does not show.

   </Limits>

   </Check>
   ```

4. Items are sorted newest first. If two items share the same `date`, give them distinct `order` values (the higher number comes first); the unit tests require every `(date, order)` pair to be unique.
