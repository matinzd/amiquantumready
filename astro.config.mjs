// @ts-check
import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import sitemap from '@astrojs/sitemap';
import { SERVICES } from './src/data/services';

// Placeholder pages are noindex, so keep them out of the sitemap too.
const placeholders = SERVICES.filter((s) => s.status !== 'available').map((s) => `/check/${s.id}/`);

// https://astro.build/config
export default defineConfig({
  site: 'https://amiquantumready.org',
  trailingSlash: 'always',
  vite: {
    plugins: [tailwindcss()],
  },
  integrations: [sitemap({ filter: (page) => !placeholders.some((p) => page.endsWith(p)) })],
});
