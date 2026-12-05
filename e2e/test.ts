// Shared test setup for the deterministic suite. Every request that leaves
// localhost is aborted and recorded unless a test mocks it, and a test fails
// if it made such a request. Page routes win over the context route.

import { test as base, expect, type Page, type Route } from "@playwright/test";

export { expect };

const CORS = { "access-control-allow-origin": "*" };
const PNG_1X1 = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", "base64");

const isLocal = (url: URL) => url.hostname === "localhost" || url.hostname === "127.0.0.1";

export const test = base.extend<{ external: string[] }>({
  external: [
    async ({ context }, use) => {
      const seen: string[] = [];
      await context.route(
        (url) => !isLocal(url),
        (route) => {
          seen.push(route.request().url());
          return route.abort("blockedbyclient");
        },
      );
      // Vercel Web Analytics is not part of the static preview.
      await context.route("**/_vercel/**", (route) => route.fulfill({ status: 200, contentType: "text/javascript", body: "" }));
      await context.route("https://avatars.githubusercontent.com/**", (route) => route.fulfill({ contentType: "image/png", body: PNG_1X1, headers: CORS }));
      await use(seen);
      expect(seen, "requests that left localhost without a mock").toEqual([]);
    },
    { auto: true },
  ],
});

/** Answers requests matching `url` with a JSON body. */
export function mockJson(page: Page, url: string | RegExp, body: unknown, status = 200) {
  return page.route(url, (route) => route.fulfill({ status, contentType: "application/json", headers: CORS, body: JSON.stringify(body) }));
}

/** Mocks a POST endpoint of our own and records each request body. */
export async function mockEndpoint(page: Page, path: "/api/tls/" | "/api/ssh/", reply: { status?: number; body: unknown } | ((route: Route) => Promise<void>)) {
  const requests: { url: string; method: string; body: unknown }[] = [];
  await page.route(`**${path}`, (route) => {
    const r = route.request();
    requests.push({ url: r.url(), method: r.method(), body: r.postDataJSON() });
    if (typeof reply === "function") return reply(route);
    return route.fulfill({ status: reply.status ?? 200, contentType: "application/json", body: JSON.stringify(reply.body) });
  });
  return requests;
}

/** The report banner, for example "Overall: Moderate". */
export const overall = (page: Page) => page.locator("#state-report").getByText(/^Overall: /);

/** The left and right content edges of every `.page` container, as "left-right" strings. One value means they all line up. */
export const pageEdges = (page: Page) =>
  page.evaluate(() => [
    ...new Set(
      [...document.querySelectorAll<HTMLElement>(".page")]
        .filter((e) => e.offsetParent !== null)
        .map((e) => {
          const r = e.getBoundingClientRect();
          const s = getComputedStyle(e);
          return `${Math.round(r.left + parseFloat(s.paddingLeft))}-${Math.round(r.right - parseFloat(s.paddingRight))}`;
        }),
    ),
  ]);
