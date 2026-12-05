import { describe, expect, it } from "vitest";
import { latestNewsDate, NEWS, newsHref, type NewsItem } from "../src/data/awareness";
import { SERVICES, serviceHref } from "../src/data/services";
import { SITE } from "../src/config/site";
import {
  absoluteUrl,
  breadcrumbJsonLd,
  buildLlmsTxt,
  buildRssXml,
  graphJsonLd,
  newsArticleJsonLd,
  newsCollectionJsonLd,
  ORG_ID,
  webApplicationJsonLd,
  webPageJsonLd,
  WEBSITE_ID,
} from "../src/lib/seo";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const AVAILABLE_IDS = new Set(SERVICES.filter((s) => s.status === "available").map((s) => s.id));

describe("NEWS data invariants", () => {
  it("has unique slugs, valid ISO dates, and newest-first ordering", () => {
    const ids = NEWS.map((n) => n.id);
    expect(new Set(ids).size).toBe(ids.length);

    for (let i = 0; i < NEWS.length; i++) {
      const item = NEWS[i];
      expect(item.id).toMatch(/^[a-z0-9-]+$/);
      expect(item.date).toMatch(ISO_DATE);
      if (item.updated) {
        expect(item.updated).toMatch(ISO_DATE);
        expect(item.updated >= item.date).toBe(true);
      }
      if (i > 0) {
        expect(NEWS[i - 1].date >= item.date).toBe(true);
      }
    }
  });

  it("has concise meta descriptions, https primary sources, and valid relatedChecks", () => {
    for (const item of NEWS) {
      expect(item.description.length).toBeGreaterThanOrEqual(80);
      expect(item.description.length).toBeLessThanOrEqual(160);
      expect(item.title.length).toBeLessThanOrEqual(110);
      expect(item.source.url).toMatch(/^https:\/\//);
      expect(item.body.length).toBeGreaterThan(0);
      for (const text of Object.values(item.brief)) expect(text.length).toBeGreaterThan(20);
      if (item.actionBy) expect(item.actionBy).toMatch(ISO_DATE);
      for (const id of item.relatedChecks ?? []) {
        expect(AVAILABLE_IDS.has(id)).toBe(true);
      }
    }
  });

  it("computes the latest date across date and updated fields", () => {
    expect(latestNewsDate(NEWS)).toBe("2026-12-03");
    expect(
      latestNewsDate([
        { ...NEWS[0], date: "2026-11-01", updated: "2026-12-10" },
        { ...NEWS[1], date: "2026-12-05", updated: undefined },
      ]),
    ).toBe("2026-12-10");
  });
});

describe("schema.org JSON-LD builders", () => {
  it("wraps page nodes with Organization and WebSite in a self-contained @graph", () => {
    const doc = graphJsonLd(
      webApplicationJsonLd({ name: SITE.name, path: "/", description: SITE.description }),
    ) as { "@context": string; "@graph": Record<string, unknown>[] };

    expect(doc["@context"]).toBe("https://schema.org");
    const types = doc["@graph"].map((n) => n["@type"]);
    expect(types).toEqual(["Organization", "WebSite", "WebApplication"]);
    expect(doc["@graph"][0]["@id"]).toBe(ORG_ID);
    expect(doc["@graph"][1]["@id"]).toBe(WEBSITE_ID);
  });

  it("builds valid BreadcrumbList with 1-based positions and absolute URLs", () => {
    const node = breadcrumbJsonLd([
      { name: "Home", path: "/" },
      { name: "Post-quantum news", path: "/news/" },
    ]) as { "@type": string; itemListElement: Array<{ position: number; name: string; item: string }> };

    expect(node["@type"]).toBe("BreadcrumbList");
    expect(node.itemListElement).toEqual([
      { "@type": "ListItem", position: 1, name: "Home", item: `${SITE.url}/` },
      { "@type": "ListItem", position: 2, name: "Post-quantum news", item: `${SITE.url}/news/` },
    ]);
  });

  it("builds valid NewsArticle JSON-LD citing the primary source", () => {
    const item = NEWS[0];
    const node = newsArticleJsonLd(item) as Record<string, unknown>;
    expect(node["@type"]).toBe("NewsArticle");
    expect(node.headline).toBe(item.title);
    expect(node.description).toBe(item.description);
    expect(node.datePublished).toBe(item.date);
    expect(node.dateModified).toBe(item.updated ?? item.date);
    expect(node.url).toBe(absoluteUrl(newsHref(item)));
    expect(node.isBasedOn).toEqual({
      "@type": "CreativeWork",
      name: item.source.label,
      url: item.source.url,
    });
  });

  it("builds CollectionPage with descending ItemList for /news/", () => {
    const node = newsCollectionJsonLd(NEWS, "News description") as {
      "@type": string;
      mainEntity: { numberOfItems: number; itemListElement: Array<{ position: number; url: string }> };
    };
    expect(node["@type"]).toBe("CollectionPage");
    expect(node.mainEntity.numberOfItems).toBe(NEWS.length);
    expect(node.mainEntity.itemListElement[0].position).toBe(1);
    expect(node.mainEntity.itemListElement[0].url).toBe(absoluteUrl(newsHref(NEWS[0])));
  });

  it("builds WebPage with optional dateModified", () => {
    const page = webPageJsonLd({
      name: "Privacy policy",
      path: "/privacy/",
      description: "Privacy",
      dateModified: SITE.privacyUpdated,
    });
    expect(page["@type"]).toBe("WebPage");
    expect(page.dateModified).toBe(SITE.privacyUpdated);
  });
});

describe("RSS 2.0 feed generator", () => {
  it("generates a valid RSS 2.0 feed containing all news items", () => {
    const xml = buildRssXml(NEWS);
    expect(xml).toContain('<?xml version="1.0" encoding="UTF-8"?>');
    expect(xml).toContain('<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">');
    expect(xml).toContain(`<atom:link href="${SITE.url}/rss.xml" rel="self" type="application/rss+xml" />`);
    for (const item of NEWS) {
      const url = absoluteUrl(newsHref(item));
      expect(xml).toContain(`<link>${url}</link>`);
      expect(xml).toContain(`<guid isPermaLink="true">${url}</guid>`);
    }
  });

  it("escapes special XML characters in titles and bodies", () => {
    const sample: NewsItem = {
      id: "xml-test",
      date: "2026-12-04",
      badge: "Test & <Verify>",
      title: `A & B < "C" > 'D'`,
      description: "A test description that is sufficiently long for validation checks in unit tests.",
      body: ["Body with <tag> & \"quotes\"."],
      brief: { what: "What", who: "Who", todo: "To do" },
      source: { label: "Source & link", url: "https://example.com/?a=1&b=2" },
    };
    const xml = buildRssXml([sample]);
    expect(xml).toContain("<title>A &amp; B &lt; &quot;C&quot; &gt; &apos;D&apos;</title>");
    expect(xml).toContain("<category>Test &amp; &lt;Verify&gt;</category>");
    expect(xml).toContain("https://example.com/?a=1&amp;b=2");
  });
});

describe("llms.txt generator", () => {
  it("lists all available checks and news articles without coming-soon checks", () => {
    const text = buildLlmsTxt();
    expect(text).toContain(`# ${SITE.name}`);
    for (const s of SERVICES) {
      const url = absoluteUrl(serviceHref(s));
      if (s.status === "available") expect(text).toContain(url);
      else expect(text).not.toContain(url);
    }
    for (const item of NEWS) {
      expect(text).toContain(absoluteUrl(newsHref(item)));
    }
    expect(text).toContain(`${SITE.url}/rss.xml`);
    expect(text).toContain(`${SITE.url}/sitemap-index.xml`);
  });
});
