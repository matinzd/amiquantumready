// @ts-check
import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import sitemap from '@astrojs/sitemap';
import vercel from '@astrojs/vercel';
import { SERVICES } from './src/data/services';

// Placeholder pages are noindex, so keep them out of the sitemap too.
const placeholders = SERVICES.filter((s) => s.status !== 'available').map((s) => `/check/${s.id}/`);

// https://astro.build/config
export default defineConfig({
  site: 'https://amiquantumready.org',
  trailingSlash: 'always',
  // Pages stay static. Only the endpoints in src/pages/api/ (prerender = false) run as a Vercel function.
  adapter: vercel(),
  vite: {
    plugins: [tailwindcss()],
  },
  integrations: [sitemap({ filter: (page) => !placeholders.some((p) => page.endsWith(p)) })],
});
