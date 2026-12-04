// Deterministic end-to-end suite: `npm run test:e2e`. No real network: every
// request that leaves localhost is mocked or aborted in the browser (see
// e2e/test.ts). It runs against a production build served by
// scripts/preview.mjs, so the CSS is the real CSS. The endpoints do not run
// there, but the tests mock /api/tls/ and /api/ssh/ in the browser anyway.
// The live suite with real network is in playwright.live.config.ts.

import { defineConfig, devices } from "@playwright/test";

const PORT = 4610;

const shared = { reducedMotion: "reduce", locale: "en-US", timezoneId: "UTC" } as const;
// Chromium with the iPhone 13 screen, touch and user agent (the device itself defaults to WebKit).
const iphone = { ...devices["iPhone 13"], defaultBrowserType: undefined, browserName: "chromium", ...shared } as const;

export default defineConfig({
  testDir: "e2e",
  testIgnore: "live/**",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI ? "github" : "list",
  use: { baseURL: `http://localhost:${PORT}`, trace: "retain-on-failure" },
  projects: [
    { name: "desktop", testMatch: "checks/**/*.spec.ts", use: { ...devices["Desktop Chrome"], ...shared } },
    { name: "mobile", testMatch: "mobile.spec.ts", use: iphone },
    { name: "no-js", testMatch: "no-js.spec.ts", use: { ...iphone, javaScriptEnabled: false } },
  ],
  webServer: {
    command: "npm run build && node scripts/preview.mjs",
    url: `http://localhost:${PORT}/`,
    env: { PORT: String(PORT) },
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
