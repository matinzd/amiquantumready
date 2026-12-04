// Live suite: `npm run test:e2e:live`. Real checks with real network, so
// results can change when the checked servers change. By default it starts
// `astro dev`, the only local server that runs the endpoints. --ignore-lock
// keeps it in the foreground: Astro moves it to the background when it
// detects an AI agent, and Playwright then thinks it exited.
//
// BASE_URL=https://<deployment> runs it against a deployment instead. For a
// deployment behind Vercel Authentication, set VERCEL_OIDC_TOKEN too, for
// example with `npx vercel env run -- npm run test:e2e:live`.

import { defineConfig, devices } from "@playwright/test";

const PORT = 4611;
const baseURL = process.env.BASE_URL ?? `http://localhost:${PORT}`;
const token = process.env.BASE_URL ? process.env.VERCEL_OIDC_TOKEN : undefined;

export default defineConfig({
  testDir: "e2e/live",
  timeout: 45_000,
  expect: { timeout: 20_000 },
  retries: 1,
  reporter: "list",
  use: {
    ...devices["Desktop Chrome"],
    baseURL,
    // The tests open only our own pages, which call only our own endpoints.
    extraHTTPHeaders: token ? { "x-vercel-trusted-oidc-idp-token": token } : undefined,
    // A trace would store the header, so keep none.
    trace: "off",
  },
  webServer: process.env.BASE_URL
    ? undefined
    : { command: `npx astro dev --port ${PORT} --ignore-lock`, url: `http://localhost:${PORT}/`, reuseExistingServer: false, timeout: 120_000 },
});
