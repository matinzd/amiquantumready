# Server checks: operations

The website (TLS) and SSH server checks run on a Vercel Function, because browsers cannot open raw TLS or SSH connections. Every other check runs in the visitor's browser. This page records how the function is set up, protected and tested, with the commands used.

## How it works

- Endpoints: `POST /api/tls/` and `POST /api/ssh/` (the trailing slash is required; without it Vercel answers 308). Body: `{"host":"example.com"}`, JSON only, 1 KiB maximum.
- Responses: `200 {"result": ...}` or `{"error":{"kind","message"}}` with `Cache-Control: no-store`. Kinds: invalid 400, blocked 403, not-found 404, refused 502, network 502, timeout 504, internal 500.
- Every page stays static. Only the two endpoints use `export const prerender = false` with the `@astrojs/vercel` adapter.
- Node.js is pinned to 24 (`engines` in `package.json`). Node 22 does not report the negotiated TLS group, so the website check needs Node 24 or later.
- Certificate chain (website check): the function reads the certificates the server sent (`getPeerX509Certificate()` and its `issuerCertificate` links, which add nothing from the trust store) and rebuilds the path to a root the way OpenSSL does by default: for each certificate, an issuer from the trust store wins over one the server sent. The trust store is the one Node.js uses by default (`tls.getCACertificates("default")`, the Mozilla list). Each certificate is marked "sent" or "trust-store". Certificates the server sent that are not on the path (often a cross-signed copy of the root) are listed as unused and not rated. When no root is found, the report shows "Root not found", or "Root not shown" if the chain still validated. No second connection is made. For the test fixtures, the paths match `openssl verify -show_chain` with the same store.
- Root rating: only the root's public key is rated. Its self-signature is not, because RFC 5280 section 6.1 does not include a self-signed trust anchor in the certification path.

## Protections

| Risk | Protection | Where |
| --- | --- | --- |
| Requests to internal addresses (SSRF) | Every A and AAAA answer is checked against the IANA special-purpose registries and multicast. IPv6 allows only `2000::/3`. NAT64 `64:ff9b::/96` is checked by its embedded IPv4 address. The function then connects to the checked IP, not to the name, so DNS cannot change between the check and the connection. | `src/lib/net/guard.ts` |
| Port scanning | Fixed ports: 443 for TLS and 22 for SSH. The request cannot choose a port. | `src/lib/net/connect.ts` |
| Slow or large answers | One 8 s deadline for DNS, connect, handshake and reads. DNS queries are cancelled when it passes. SSH reads stop at 64 KiB. The TLS check has no byte cap of its own: OpenSSL's certificate-list limit (100 kB by default) bounds the handshake, and a larger list fails with "The server sent a certificate list larger than our TLS library accepts (100 kB), so the check stopped." | `src/lib/net/`, `src/lib/tls/check.ts` |
| Hostname in logs | The host is sent only in the POST body, never in the URL. The code logs nothing and error messages never contain the host. | `src/lib/net/handler.ts` |
| Hostname in page URLs and Referer | Check pages keep the value in the fragment (`#q=`), which browsers never send. An old `?q=` link still reaches Vercel once; the page then moves the value to the fragment with `history.replaceState`. The two endpoint fetches use `referrerPolicy: "no-referrer"`. | `src/scripts/ui.ts`, `src/components/SearchForm.astro` |
| Request floods | Vercel Firewall rate limit, see below. | Vercel project settings |

Known limit: Vercel Functions have no IPv6 egress. A host with only IPv6 addresses cannot be checked (tested on 2026-12-04 with `ipv6.google.com`). When the only target is IPv6 and the socket reports no route (`ENETUNREACH`, `EHOSTUNREACH`, `EADDRNOTAVAIL` or `EAFNOSUPPORT`), the endpoints answer 502 `network` with "This host has only IPv6 addresses, and our server cannot reach IPv6 yet." (`src/lib/net/connect.ts`). Other error codes keep the generic "The connection failed or closed early."

## Vercel Firewall rate limit

Added and published on 2026-12-04 with the project owner's approval.

| Setting | Value |
| --- | --- |
| Name | Rate limit server checks |
| Condition | path starts with `/api/` |
| Limit | 20 requests per 60 s per IP (fixed window) |
| When exceeded | 429 |
| Applies to | production and preview deployments |

Counters are per region, so a client that reaches several regions can send a little more.

The 429 comes from Vercel, not from our handler, so its body may not be our JSON. The pages read every endpoint response through `readCheckResponse` (`src/lib/net/host.ts`) and show "Too many checks from your network. Wait a minute, then try again." for any 429. A body that is not our JSON shows the generic error.

Commands used (run from a directory linked to the project):

```sh
# See the current firewall state
npx vercel@latest firewall overview

# Stage the rule (a draft, not live yet)
npx vercel@latest firewall rules add "Rate limit server checks" \
  --condition '{"type":"path","op":"pre","value":"/api/"}' \
  --action rate_limit --rate-limit-window 60 --rate-limit-requests 20 \
  --rate-limit-keys ip --rate-limit-action rate_limit --yes

# Review the draft
npx vercel@latest firewall diff

# Publish. Without approval the CLI prints the exact command to run,
# including a --effects-digest that ties the approval to this draft.
npx vercel@latest firewall publish
npx vercel@latest firewall publish --confirm-name amiquantumready --effects-digest <digest>
```

Change or remove it later:

```sh
npx vercel@latest firewall rules inspect "Rate limit server checks"
npx vercel@latest firewall rules update "Rate limit server checks" --rate-limit-requests 30 --yes
npx vercel@latest firewall rules disable "Rate limit server checks"
npx vercel@latest firewall publish   # every change above is a draft until published
```

See hits in the dashboard: Vercel → amiquantumready → Firewall → Traffic, or `npx vercel@latest firewall traffic list --since 24h`.

## Testing a protected preview

Preview deployments use Vercel Authentication, so plain `curl` gets a login page. Do not turn the protection off. Use your own Vercel login instead.

```sh
# One time: log in and link the directory (writes .vercel/ and .env.local, both git-ignored)
npx vercel@latest login
npx vercel@latest link --yes --project amiquantumready --scope matinzds-projects

# Single requests
U=https://amiquantumready-git-<branch>-matinzds-projects.vercel.app
npx vercel@latest curl $U/api/tls/ -s -X POST \
  -H 'content-type: application/json' -d '{"host":"cloudflare.com"}'

# Many requests, or a browser test: send the short-lived OIDC token as a header.
# Never print the token or commit .env.local.
npx vercel@latest env run -- sh -c 'for i in $(seq 1 25); do
  curl -s -o /dev/null -w "%{http_code} " -X POST \
    -H "x-vercel-trusted-oidc-idp-token: $VERCEL_OIDC_TOKEN" \
    -H "content-type: application/json" -d "{\"host\":\"bad host\"}" "'$U'/api/tls/"
done'
```

## Verified on the preview (2026-12-04)

| Test | Result |
| --- | --- |
| `cloudflare.com` website check | 200, TLS 1.3, `X25519MLKEM768`: Vercel's runtime negotiates post-quantum key exchange |
| `amazon.com` website check | 200, TLS 1.3, `X25519` (classical) |
| `github.com`, `gitlab.com`, `frs.sourceforge.net` SSH check | 200 in 0.4 to 1.0 s: outbound port 22 works |
| `127.0.0.1`, `169.254.169.254`, `10.0.0.1.nip.io` | 403 blocked |
| Name that does not exist | 404 not-found |
| `GET /api/tls/` | 405 with `Allow: POST` and `Cache-Control: no-store` |
| `text/plain` body | 415 |
| `POST /api/tls` (no slash) | 308 to `/api/tls/` |
| `ipv6.google.com` (IPv6 only), both checks | 502 `network`: "This host has only IPv6 addresses, and our server cannot reach IPv6 yet." (no IPv6 egress; retested at db45936) |
| 25 requests in a row | 20 answered, then 429 |
