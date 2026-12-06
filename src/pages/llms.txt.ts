import type { APIRoute } from "astro";
import { getNews } from "../data/news";
import { buildLlmsTxt } from "../lib/seo";

export const GET: APIRoute = async () =>
  new Response(buildLlmsTxt(await getNews()), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
