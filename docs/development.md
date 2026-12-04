# Development

How to run, test, extend and deploy the site. For how it works, see [architecture.md](architecture.md).

## Setup

Requires Node.js 24 (`engines` in `package.json`). Node 22 does not report the negotiated TLS group, and Vercel uses the same version for the server function.

```sh
npm install
npm run dev     # http://localhost:4321, pages and the /api/ endpoints
npm test        # unit tests (parsers, ratings, API clients with mocked fetch)
npm run check   # type check
npm run build   # static site in dist/client/, Vercel output in .vercel/output/
npm run preview # serves dist/client/ (pages only; `astro preview` does not support the Vercel adapter)
```

## End-to-end tests

```sh
npx playwright install chromium   # first run only
npm run test:e2e        # against a production build, with all network mocked
npm run test:e2e:live   # real checks through `astro dev` (needs network)
```

In the deterministic suite, any request that leaves localhost without a mock fails the test. To run the live suite against a deployment, set `BASE_URL`. For a preview behind Vercel Authentication, the suite also needs `VERCEL_OIDC_TOKEN`:

```sh
BASE_URL=https://<preview> npx vercel env run -- npm run test:e2e:live
```

## Trying an endpoint

Run `npm run dev` and send the hostname in a JSON body. The URL needs the trailing slash:

```sh
curl -X POST -H 'Content-Type: application/json' -d '{"host":"example.com"}' http://localhost:4321/api/tls/
```

Responses are `200 {"result": ...}` or `{"error":{"kind","message"}}` with kinds invalid 400, blocked 403, not-found 404, refused 502, network 502, timeout 504 and internal 500.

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

- Vercel deploys every push to `main`. The pages are static (`dist/client/`), and the two endpoints in `src/pages/api/` run as one Vercel Function.
- Vercel Web Analytics is turned on in the Vercel dashboard. See [architecture.md](architecture.md#privacy-design) for the privacy filter.
- The server function's firewall rule, the commands used and the preview tests are in [server-checks.md](server-checks.md).
- Submit `https://amiquantumready.org/sitemap-index.xml` in Google Search Console and Bing Webmaster Tools.
- IndexNow (Bing, Yandex, Naver and others) is notified automatically: `.github/workflows/indexnow.yml` runs `npm run indexnow` when Vercel reports a successful deploy of `main`. You can also run it from the Actions tab, or locally with `npm run indexnow` (`-- --dry-run` shows what it sends). The key file is `public/<key>.txt`.
- Check the link preview with a social card validator.
