// Reads the news frontmatter straight from the files, for code that cannot use astro:content:
// astro.config.mjs (sitemap dates) and the unit tests.

import { readdirSync, readFileSync } from "node:fs";
import { parse } from "yaml";
import { newsSchema, sortNews, type NewsItem } from "../data/awareness";

const DIR = new URL("../content/news/", import.meta.url);
const FRONTMATTER = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/;

export function parseNewsFile(source: string, id: string): NewsItem {
  const match = source.match(FRONTMATTER);
  if (!match) throw new Error(`Missing frontmatter in ${id}.mdx`);
  if (!source.slice(match[0].length).trim()) throw new Error(`Empty article body in ${id}.mdx`);
  // Match Astro's frontmatter parser (yaml core schema + timestamp + merge) so unquoted dates fail newsSchema.
  const parsed = newsSchema.safeParse(parse(match[1], { customTags: ["timestamp"], merge: true }));
  if (!parsed.success) {
    const details = parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ");
    throw new Error(`Invalid frontmatter in ${id}.mdx: ${details}`);
  }
  return { id, ...parsed.data };
}

export function readNewsFiles(): NewsItem[] {
  const items = readdirSync(DIR)
    .filter((file) => file.endsWith(".mdx"))
    .map((file) => parseNewsFile(readFileSync(new URL(file, DIR), "utf8"), file.replace(/\.mdx$/, "")));
  return sortNews(items);
}
