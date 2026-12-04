// @ts-check
import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import sitemap from '@astrojs/sitemap';
import vercel from '@astrojs/vercel';
import { SERVICES } from './src/data/services';
import { SITE } from './src/config/site';
import { latestNewsDate, NEWS, newsHref } from './src/data/awareness';

// Placeholder pages are noindex, so keep them out of the sitemap too.
const placeholders = SERVICES.filter((s) => s.status !== 'available').map((s) => `/check/${s.id}/`);

// Accurate last-modified dates for sitemap <lastmod> entries.
const latestNews = latestNewsDate(NEWS);
const lastmodByPath = new Map([
  ['/', latestNews],
  ['/news/', latestNews],
  ['/privacy/', SITE.privacyUpdated],
  ...NEWS.map((item) => /** @type {[string, string]} */ ([newsHref(item), item.updated ?? item.date])),
]);

// https://astro.build/config
export default defineConfig({
  site: SITE.url,
  trailingSlash: 'always',
  // Pages stay static. Only the endpoints in src/pages/api/ (prerender = false) run as a Vercel function.
  adapter: vercel(),
  vite: {
    plugins: [tailwindcss()],
  },
  integrations: [
    sitemap({
      filter: (page) => !placeholders.some((p) => page.endsWith(p)),
      serialize: (item) => {
        const pathname = new URL(item.url).pathname;
        const date = lastmodByPath.get(pathname);
        if (date) item.lastmod = `${date}T00:00:00.000Z`;
        return item;
      },
    }),
  ],
});
