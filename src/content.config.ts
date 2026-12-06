import { defineCollection } from "astro:content";
import { glob } from "astro/loaders";
import { newsSchema } from "./data/awareness";

// One MDX file per news item. The file name is the item's id and its /news/<id>/ slug.
const news = defineCollection({
  loader: glob({ pattern: "*.mdx", base: "./src/content/news" }),
  schema: newsSchema,
});

export const collections = { news };
