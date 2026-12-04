import type { APIRoute } from "astro";
import { buildRssXml } from "../lib/seo";

export const GET: APIRoute = () =>
  new Response(buildRssXml(), {
    headers: { "Content-Type": "application/rss+xml; charset=utf-8" },
  });
