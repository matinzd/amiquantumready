// Pure SEO helpers: schema.org JSON-LD graph builders, RSS 2.0 XML, and llms.txt.
// Kept pure (no DOM or Astro runtime imports) so everything is unit-tested.

import { SITE } from "../config/site";
import { CIRG, latestNewsDate, newsHref, type NewsItem } from "../data/awareness";
import { ALGORITHM_ROWS, NIST_STANDARDS } from "../data/guide";
import { SERVICES, serviceHref } from "../data/services";

export interface Breadcrumb {
  name: string;
  path: string;
}

export const ORG_ID = `${SITE.url}/#organization`;
export const WEBSITE_ID = `${SITE.url}/#website`;
export const OG_IMAGE_URL = `${SITE.url}/og-image.png`;
export const LOGO_URL = `${SITE.url}/icon-512.png`;

export function absoluteUrl(path: string): string {
  return new URL(path, SITE.url).toString();
}

export function organizationJsonLd(): Record<string, unknown> {
  return {
    "@type": "Organization",
    "@id": ORG_ID,
    name: SITE.name,
    url: `${SITE.url}/`,
    logo: {
      "@type": "ImageObject",
      url: LOGO_URL,
      width: 512,
      height: 512,
    },
    sameAs: [SITE.repo],
  };
}

export function websiteJsonLd(): Record<string, unknown> {
  return {
    "@type": "WebSite",
    "@id": WEBSITE_ID,
    name: SITE.name,
    url: `${SITE.url}/`,
    description: SITE.description,
    inLanguage: "en",
    publisher: { "@id": ORG_ID },
    sameAs: [SITE.repo],
  };
}

export function webApplicationJsonLd(opts: {
  name: string;
  path: string;
  description: string;
  featureList?: string[];
}): Record<string, unknown> {
  const url = absoluteUrl(opts.path);
  return {
    "@type": "WebApplication",
    "@id": `${url}#app`,
    name: opts.name,
    url,
    description: opts.description,
    applicationCategory: "SecurityApplication",
    operatingSystem: "Any (web browser)",
    browserRequirements: "Requires JavaScript",
    isAccessibleForFree: true,
    inLanguage: "en",
    image: OG_IMAGE_URL,
    sameAs: [SITE.repo],
    publisher: { "@id": ORG_ID },
    isPartOf: { "@id": WEBSITE_ID },
    offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
    ...(opts.featureList && opts.featureList.length > 0 ? { featureList: opts.featureList } : {}),
  };
}

export function breadcrumbJsonLd(crumbs: Breadcrumb[]): Record<string, unknown> {
  return {
    "@type": "BreadcrumbList",
    itemListElement: crumbs.map((c, i) => ({
      "@type": "ListItem",
      position: i + 1,
      name: c.name,
      item: absoluteUrl(c.path),
    })),
  };
}

export function webPageJsonLd(opts: {
  name: string;
  path: string;
  description: string;
  dateModified?: string;
}): Record<string, unknown> {
  const url = absoluteUrl(opts.path);
  return {
    "@type": "WebPage",
    "@id": `${url}#webpage`,
    name: opts.name,
    url,
    description: opts.description,
    inLanguage: "en",
    isPartOf: { "@id": WEBSITE_ID },
    ...(opts.dateModified ? { dateModified: opts.dateModified } : {}),
  };
}

export function newsCollectionJsonLd(items: NewsItem[], description: string): Record<string, unknown> {
  const url = absoluteUrl("/news/");
  return {
    "@type": "CollectionPage",
    "@id": `${url}#webpage`,
    name: "Post-quantum cryptography news",
    url,
    description,
    inLanguage: "en",
    isPartOf: { "@id": WEBSITE_ID },
    mainEntity: {
      "@type": "ItemList",
      itemListOrder: "https://schema.org/ItemListOrderDescending",
      numberOfItems: items.length,
      itemListElement: items.map((item, i) => ({
        "@type": "ListItem",
        position: i + 1,
        url: absoluteUrl(newsHref(item)),
        name: item.title,
      })),
    },
  };
}

export function newsArticleJsonLd(item: NewsItem): Record<string, unknown> {
  const url = absoluteUrl(newsHref(item));
  return {
    "@type": "NewsArticle",
    "@id": `${url}#article`,
    headline: item.title,
    description: item.description,
    datePublished: item.date,
    dateModified: item.updated ?? item.date,
    inLanguage: "en",
    articleSection: item.badge,
    ...(item.keywords && item.keywords.length > 0 ? { keywords: item.keywords } : {}),
    image: {
      "@type": "ImageObject",
      url: OG_IMAGE_URL,
      width: 1200,
      height: 630,
    },
    url,
    mainEntityOfPage: { "@type": "WebPage", "@id": url },
    author: { "@id": ORG_ID },
    publisher: { "@id": ORG_ID },
    isPartOf: { "@id": WEBSITE_ID },
    isBasedOn: {
      "@type": "CreativeWork",
      name: item.source.label,
      url: item.source.url,
    },
  };
}

/** Wraps page-specific schema.org nodes in a self-contained `@graph` with Organization and WebSite. */
export function graphJsonLd(...nodes: Record<string, unknown>[]): Record<string, unknown> {
  return {
    "@context": "https://schema.org",
    "@graph": [organizationJsonLd(), websiteJsonLd(), ...nodes],
  };
}

function escapeXml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/** Escapes text for HTML embedded inside XML (`&#39;` is safer than `&apos;` in older feed readers). */
function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Rewrites site-relative `href`/`src` and fragment-only `href` links in rendered HTML for RSS readers. */
export function absolutizeRssHtml(html: string, itemUrl: string): string {
  return html
    .replace(/\b(href|src)="\/(?!\/)/g, `$1="${SITE.url}/`)
    .replace(/\bhref="#/g, `href="${itemUrl}#`);
}

function isoToRfc822(iso: string): string {
  return new Date(`${iso}T00:00:00Z`).toUTCString();
}

/** Generates a valid RSS 2.0 XML feed. `html` is each item's rendered article, carried as the description. */
export function buildRssXml(items: (NewsItem & { html: string })[]): string {
  const feedUrl = absoluteUrl("/rss.xml");
  const newsUrl = absoluteUrl("/news/");
  const lastDate = latestNewsDate(items) || "2026-11-30";

  const entries = items
    .map((item) => {
      const link = absoluteUrl(newsHref(item));
      const bodyHtml = absolutizeRssHtml(item.html, link);
      const fullText = `${bodyHtml}\n<p><a href="${escapeHtml(item.source.url)}">${escapeHtml(item.source.label)}</a></p>`;
      return [
        "    <item>",
        `      <title>${escapeXml(item.title)}</title>`,
        `      <link>${escapeXml(link)}</link>`,
        `      <guid isPermaLink="true">${escapeXml(link)}</guid>`,
        `      <pubDate>${isoToRfc822(item.date)}</pubDate>`,
        `      <category>${escapeXml(item.badge)}</category>`,
        `      <description>${escapeXml(fullText)}</description>`,
        "    </item>",
      ].join("\n");
    })
    .join("\n");

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
    "  <channel>",
    `    <title>${escapeXml(`${SITE.name} — Post-quantum news`)}</title>`,
    `    <link>${escapeXml(newsUrl)}</link>`,
    `    <description>${escapeXml("Verified post-quantum cryptography news: browser certificate changes, expert reviews and what to do, with links to primary sources.")}</description>`,
    "    <language>en-us</language>",
    `    <lastBuildDate>${isoToRfc822(lastDate)}</lastBuildDate>`,
    `    <atom:link href="${escapeXml(feedUrl)}" rel="self" type="application/rss+xml" />`,
    entries,
    "  </channel>",
    "</rss>",
    "",
  ].join("\n");
}

/** Generates `/llms.txt` from the site's structured data so AI search tools stay in sync. */
export function buildLlmsTxt(news: NewsItem[]): string {
  const available = SERVICES.filter((s) => s.status === "available");
  const lines = [
    `# ${SITE.name}`,
    "",
    `> ${SITE.description} Most checks run in the visitor's browser against public APIs. The website and SSH server checks run on our server function, which receives only the hostname, connects once and stores nothing. No sign-in, no cookies, and no results are stored.`,
    "",
    "## Available checks",
    "",
    ...available.map((s) => `- [${s.name}](${absoluteUrl(serviceHref(s))}): ${s.description}`),
    "",
    "## Post-quantum news",
    "",
    `- [All post-quantum news](${absoluteUrl("/news/")})`,
    `- [RSS feed](${absoluteUrl("/rss.xml")})`,
    ...news.map((item) => `- [${item.title}](${absoluteUrl(newsHref(item))}) (${item.date}): ${item.description}`),
    "",
    "## Algorithms and post-quantum alternatives",
    "",
    ...ALGORITHM_ROWS.map((r) => `- **${r.check}**: vulnerable: ${r.vulnerable}. Post-quantum: ${r.postQuantum}`),
    "",
    "## Referenced standards and primary sources",
    "",
    ...NIST_STANDARDS.map((s) => `- [${s.id} (${s.name})](${s.url}): ${s.use}`),
    `- [${CIRG.name}](${CIRG.url}): ${CIRG.description}`,
    "",
    "## Project",
    "",
    `- [Homepage](${SITE.url}/)`,
    `- [Learn: why it matters, ratings, algorithms and FAQ](${absoluteUrl("/learn/")})`,
    `- [Privacy policy](${absoluteUrl("/privacy/")})`,
    `- [Source code](${SITE.repo})`,
    `- [Sitemap](${absoluteUrl("/sitemap-index.xml")})`,
    "",
  ];
  return lines.join("\n");
}
