// Small DOM helpers shared by the client-side reports. All text is inserted
// with text nodes, never as HTML, so API data cannot inject markup.

import { SEVERITY_LABEL, SEVERITY_ORDER, type Finding, type Severity } from "../lib/assess";
import { RATING_TEXT } from "../data/guide";
import { assessPgpKey, parsePgpKeys, pgpKeyLabel, type PgpKey } from "../lib/openpgp";

export type Child = Node | string | null | false | undefined;

export function el(tag: string, className = "", ...children: Child[]): HTMLElement {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const c of children) if (c) node.append(c);
  return node;
}

/** Renders `code` spans from plain text without using innerHTML. */
export function richText(text: string): Node[] {
  return text.split(/`([^`]+)`/).map((part, i) =>
    i % 2 ? el("code", "rounded bg-slate-100 px-1 py-0.5 font-mono text-[0.9em] text-slate-800", part) : document.createTextNode(part),
  );
}

export const SEV_STYLE: Record<Severity, { badge: string; banner: string }> = {
  high: { badge: "bg-red-100 text-red-800", banner: "bg-sev-high" },
  moderate: { badge: "bg-amber-100 text-amber-900", banner: "bg-sev-moderate" },
  info: { badge: "bg-sky-100 text-sky-800", banner: "bg-sev-info" },
  none: { badge: "bg-emerald-100 text-emerald-800", banner: "bg-sev-none" },
};

export const badge = (s: Severity) =>
  el("span", `rounded-full px-2.5 py-0.5 text-xs font-semibold ${SEV_STYLE[s].badge}`, SEVERITY_LABEL[s]);

export function stat(label: string, value: string | number, mono = false) {
  return el(
    "div",
    "rounded-xl border border-slate-200 bg-white p-4",
    el("p", "text-sm text-slate-500", label),
    el("p", `mt-1 font-bold break-words ${mono ? "font-mono text-lg" : "text-2xl"}`, String(value)),
  );
}

export function section(title: string, ...children: Child[]) {
  return el("section", "mt-8", el("h2", "text-lg font-bold tracking-tight", title), ...children);
}

export function show(id: "idle" | "loading" | "error" | "report") {
  for (const s of ["idle", "loading", "error", "report"]) {
    const node = document.getElementById(`state-${s}`);
    if (node) node.hidden = s !== id;
  }
}

/**
 * Reads the checked value from the URL fragment (`#q=<value>`). Browsers never
 * send the fragment to a server or in a Referer header. Old links put the value
 * in the query (`?q=`); it is moved to the fragment before any check runs.
 */
export function readQuery(): string {
  const legacy = new URLSearchParams(location.search).get("q");
  if (legacy !== null) history.replaceState(null, "", `${location.pathname}#q=${encodeURIComponent(legacy)}`);
  return new URLSearchParams(location.hash.slice(1)).get("q")?.trim() ?? "";
}

/**
 * Runs `check` for the value in the URL now and each time the fragment changes
 * (the search form on a check page only changes the fragment). `stale()` turns
 * true once a newer check has started, so an old result is not shown.
 */
export function onQuery(check: (q: string, stale: () => boolean) => Promise<void>) {
  let current = 0;
  const run = () => {
    const q = readQuery();
    // A link to a section on the page (#faq) is not a new check.
    if (location.hash && !new URLSearchParams(location.hash.slice(1)).has("q")) return;
    const id = ++current;
    document.querySelector<HTMLInputElement>("#search-input")!.value = q;
    if (!q) return show("idle");
    void check(q, () => id !== current);
  };
  addEventListener("hashchange", run);
  run();
}


/**
 * Findings as cards, most severe first. The title stays visible and the detail
 * folds under it; High findings start open because they need action now.
 */
export function findingCards(findings: Finding[]): HTMLElement {
  return el(
    "div",
    "mt-3 space-y-3",
    ...[...findings]
      .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))
      .map((f) => {
        const details = el(
          "details",
          "group",
          el(
            "summary",
            "flex cursor-pointer list-none flex-wrap items-center gap-2 p-5 [&::-webkit-details-marker]:hidden",
            badge(f.severity),
            el("h3", "font-semibold", f.title),
            f.count > 0 && el("span", "text-sm text-slate-500", `${f.count} key${f.count === 1 ? "" : "s"}`),
            plusIcon("ml-auto"),
          ),
          el("p", "-mt-2 px-5 pb-5 text-sm leading-relaxed text-slate-700", ...richText(f.detail)),
        ) as HTMLDetailsElement;
        details.open = f.severity === "high";
        return el("article", "rounded-xl border border-slate-200 bg-white", details);
      }),
  );
}

/** One line under a report's headline that says what its overall rating means, with a link to all ratings. */
export function ratingNote(s: Severity): HTMLElement | null {
  if (s !== "high" && s !== "moderate") return null;
  const link = el("a", "underline underline-offset-2", "What the ratings mean");
  link.setAttribute("href", "/learn/#ratings");
  return el("p", "mt-2 text-sm text-white/90", `${SEVERITY_LABEL[s]}: ${RATING_TEXT[s]} `, link);
}

/** The "+" that turns into "×" when its <details> opens. */
function plusIcon(extra = ""): HTMLElement {
  const plus = el("span", `${extra} text-slate-400 transition group-open:rotate-45`, "+");
  plus.setAttribute("aria-hidden", "true");
  return plus;
}

/** The scope notes at the end of a report, folded under "What this report means". */
export function aboutReport(...children: Child[]): HTMLElement {
  return el(
    "details",
    "group mt-8 rounded-xl border border-slate-200 bg-slate-50 text-sm leading-relaxed text-slate-600",
    el(
      "summary",
      "flex cursor-pointer list-none items-center justify-between gap-4 p-5 font-semibold text-slate-900 [&::-webkit-details-marker]:hidden",
      "What this report means",
      plusIcon(),
    ),
    el("div", "-mt-3 px-5 pb-5", ...children),
  );
}

export function recommendationList(items: string[]): HTMLElement {
  return el(
    "ol",
    "mt-3 list-decimal space-y-2 rounded-xl border border-slate-200 bg-white p-5 pl-10 text-sm leading-relaxed text-slate-700",
    ...[...new Set(items)].map((r) => el("li", "", ...richText(r))),
  );
}

/** A certificate: one primary key with its subkeys. */
export interface PgpCert {
  keys: PgpKey[];
  inactive: boolean;
}

/** Parses armored keys into certificates, counting the ones that fail to parse. */
export async function readCerts(entries: { armored: string | null; inactive?: boolean }[]) {
  const certs: PgpCert[] = [];
  let unreadable = 0;
  for (const e of entries) {
    try {
      if (!e.armored) throw new Error("No key data");
      certs.push({ keys: await parsePgpKeys(e.armored), inactive: e.inactive ?? false });
    } catch {
      unreadable++;
    }
  }
  return { certs, unreadable };
}

export function pgpTable(certs: PgpCert[]): HTMLElement {
  return el(
    "div",
    "mt-3 overflow-x-auto rounded-xl border border-slate-200 bg-white",
    el(
      "table",
      "w-full text-left text-sm",
      el("thead", "bg-slate-50 text-slate-500", el("tr", "", ...["Key ID", "Type", "Algorithm", "Rating"].map((h) => el("th", "px-4 py-2 font-medium", h)))),
      el(
        "tbody",
        "divide-y divide-slate-100",
        ...certs.flatMap((c) =>
          c.keys.map((k) => {
            const a = assessPgpKey(k);
            const rating = c.inactive
              ? [el("span", "rounded-full bg-slate-100 px-2.5 py-0.5 text-xs font-semibold text-slate-600", "Expired or revoked"), el("p", "mt-1 min-w-48 text-xs text-slate-500", "Can no longer be used. Not rated.")]
              : [badge(a.severity), el("p", "mt-1 min-w-48 text-xs text-slate-500", a.summary)];
            return el(
              "tr",
              "align-top",
              el("td", "px-4 py-3 font-mono text-xs text-slate-600", k.keyId),
              el("td", "px-4 py-3 whitespace-nowrap text-slate-600", k.primary ? "Primary key" : "Subkey"),
              el("td", "px-4 py-3 font-medium", pgpKeyLabel(k)),
              el("td", "px-4 py-3", ...rating),
            );
          }),
        ),
      ),
    ),
  );
}
