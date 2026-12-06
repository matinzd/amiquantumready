// News items are MDX files in src/content/news/<id>.mdx: metadata in the frontmatter, the article in the body.
// Each item must cite a primary source (the organization that made the decision), not news coverage.
// This module stays free of Astro runtime imports, so astro.config.mjs and unit tests can use it.

import { z } from "astro/zod";
import { SERVICES } from "./services";

export const CIRG = {
  name: "Cryptography Incident Review Group (CIRG)",
  url: "https://cirg.org/",
  // CIRG's own words, from cirg.org.
  description:
    "A group of cryptographers aiming to review and help navigate cryptanalytic advances. They advise on how to disclose a break, communicate with those affected, and plan for cryptographic resilience.",
  status:
    "Their first statement, published on November 30, 2026, assesses Anthropic's findings on lattice cryptography. Check the site for verified updates instead of relying on social media.",
  statement: {
    title: "Initial Assessment of Anthropic's Findings on Lattice Cryptography",
    url: "https://cirg.org/statements/1/",
    published: "2026-11-30",
  },
};

const isoDate = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "use YYYY-MM-DD in quotes")
  .refine(
    (s) => {
      const d = new Date(`${s}T00:00:00Z`);
      return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
    },
    { message: "must be a valid calendar date" },
  );
const availableChecks = SERVICES.filter((s) => s.status === "available").map((s) => s.id);

/** The frontmatter of a news item. Dates are quoted strings, so YAML does not turn them into Date objects. */
export const newsSchema = z
  .strictObject({
    /** Date of the event (YYYY-MM-DD). */
    date: isoDate,
    /** Date we last changed the text, if after `date`. */
    updated: isoDate.optional(),
    /** Orders items with the same `date`: the higher number comes first. */
    order: z.number().int().default(0),
    badge: z.string(),
    title: z.string().max(110),
    /** Shorter title for `<title>` and social previews when `title` is long. */
    seoTitle: z.string().optional(),
    /** Concise meta description for search results and social cards. */
    description: z.string().min(80).max(160),
    /** Topic keywords for NewsArticle structured data. */
    keywords: z.array(z.string()).optional(),
    /** Service IDs from `src/data/services.ts` relevant to this news item. */
    relatedChecks: z.array(z.enum(availableChecks as [string, ...string[]])).optional(),
    /** The key facts, shown in short on /news/ and as "At a glance" on the item's page. Plain text. */
    brief: z.strictObject({ what: z.string().min(21), who: z.string().min(21), todo: z.string().min(21) }),
    /** The date by which readers must act (YYYY-MM-DD), if there is one. Shown with the days left. */
    actionBy: isoDate.optional(),
    source: z.strictObject({ label: z.string(), url: z.string().regex(/^https:\/\//) }),
  })
  .refine((n) => !n.updated || n.updated >= n.date, { message: "updated must not be before date" })
  .refine((n) => !n.actionBy || n.actionBy >= n.date, { message: "actionBy must not be before date" });

/** A news item's metadata. `id` is the file name, and the /news/<id>/ slug: do not change it after publishing. */
export type NewsItem = z.output<typeof newsSchema> & { id: string };

/** Newest first. Items with the same date are ordered by `order` (higher first), then by `id`. */
export const sortNews = <T extends NewsItem>(items: T[]): T[] =>
  [...items].sort((a, b) => b.date.localeCompare(a.date) || b.order - a.order || a.id.localeCompare(b.id));

export const newsHref = (item: Pick<NewsItem, "id">): string => `/news/${item.id}/`;

/** Most recent `updated` or `date` across all news items (YYYY-MM-DD). */
export function latestNewsDate(items: Pick<NewsItem, "date" | "updated">[]): string {
  return items.reduce((latest, item) => {
    const d = item.updated ?? item.date;
    return d > latest ? d : latest;
  }, "");
}

/** The short month of a YYYY-MM-DD date, such as "Dec". */
export const shortMonth = (iso: string): string =>
  new Date(iso + "T00:00:00Z").toLocaleDateString("en-US", { month: "short", timeZone: "UTC" });

/** Formats a YYYY-MM-DD date as "December 3, 2026". */
export function formatDate(iso: string): string {
  return new Date(iso + "T00:00:00Z").toLocaleDateString("en-US", {
    year: "numeric",
    month: "long",
    day: "numeric",
    timeZone: "UTC",
  });
}
