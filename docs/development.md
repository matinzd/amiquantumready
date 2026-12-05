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

## Changing the logo

The logo is drawn in `public/favicon.svg`, `src/components/Logo.astro` and `design/og-image.html`. Keep the three in sync, then make the other icons from the SVG again:

```sh
# Full-bleed square for iOS and the web manifest: no rounded corners, no edge line
sed -E 's|<rect width="64" height="64" rx="14" fill="#0b1220"/><rect [^>]*/>|<rect width="64" height="64" fill="#0b1220"/>|' public/favicon.svg > /tmp/square.svg
rsvg-convert -w 180 -h 180 /tmp/square.svg -o public/apple-touch-icon.png
rsvg-convert -w 192 -h 192 /tmp/square.svg -o public/icon-192.png
rsvg-convert -w 512 -h 512 /tmp/square.svg -o public/icon-512.png
for s in 16 32 48; do rsvg-convert -w $s -h $s public/favicon.svg -o /tmp/fav-$s.png; done
magick /tmp/fav-16.png /tmp/fav-32.png /tmp/fav-48.png public/favicon.ico
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new --hide-scrollbars \
  --force-device-scale-factor=1 --window-size=1200,630 --virtual-time-budget=5000 \
  --screenshot=public/og-image.png "file://$PWD/design/og-image.html"
```

## Deployment and search engines

- Vercel deploys every push to `main`. The pages are static (`dist/client/`), and the two endpoints in `src/pages/api/` run as one Vercel Function.
- Vercel Web Analytics is turned on in the Vercel dashboard. See [architecture.md](architecture.md#privacy-design) for the privacy filter.
- The server function's firewall rule, the commands used and the preview tests are in [server-checks.md](server-checks.md).
- Submit `https://amiquantumready.org/sitemap-index.xml` in Google Search Console and Bing Webmaster Tools.
- IndexNow (Bing, Yandex, Naver and others) is notified automatically: `.github/workflows/indexnow.yml` runs `npm run indexnow` when Vercel reports a successful deploy of `main`. You can also run it from the Actions tab, or locally with `npm run indexnow` (`-- --dry-run` shows what it sends). The key file is `public/<key>.txt`.
- Check the link preview with a social card validator.
