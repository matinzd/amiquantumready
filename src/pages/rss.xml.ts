import type { APIRoute } from "astro";
import { getContainerRenderer } from "@astrojs/mdx/container-renderer";
import { experimental_AstroContainer as AstroContainer } from "astro/container";
import { loadRenderers } from "astro:container";
import { render } from "astro:content";
import { rssNewsComponents } from "../components/news";
import { getNewsEntries } from "../data/news";
import { buildRssXml } from "../lib/seo";

// The feed carries each article's HTML, rendered from its MDX file with clean RSS components.
export const GET: APIRoute = async () => {
  const container = await AstroContainer.create({ renderers: await loadRenderers([getContainerRenderer()]) });
  const items = await Promise.all(
    (await getNewsEntries()).map(async ({ entry, ...item }) => {
      const { Content } = await render(entry);
      const html = await container.renderToString(Content, { props: { components: rssNewsComponents } });
      return { ...item, html };
    }),
  );
  return new Response(buildRssXml(items), {
    headers: { "Content-Type": "application/rss+xml; charset=utf-8" },
  });
};
