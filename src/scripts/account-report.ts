// Client-side account check: fetch public keys from a code host, assess them,
// render the report. The page sets the host with data-platform on #account-check.
// All API data is inserted with textContent, never as HTML.

import { buildReport, assessKey, SEVERITY_LABEL, SEVERITY_ORDER, type Report, type Severity } from "../lib/assess";
import { scanGitHubUser } from "../lib/github";
import { scanGitLabUser } from "../lib/gitlab";
import { PLATFORMS, type Platform } from "../lib/platforms";
import { ScanError, type AccountScan } from "../lib/scan";
import { SITE } from "../config/site";
import { fingerprint, parseSshPublicKey, type ParsedKey } from "../lib/ssh/parse";

type Child = Node | string | null | false | undefined;

function el(tag: string, className = "", ...children: Child[]): HTMLElement {
  const node = document.createElement(tag);
  if (className) node.className = className;
  for (const c of children) if (c) node.append(c);
  return node;
}

/** Renders `code` spans from plain text without using innerHTML. */
function richText(text: string): Node[] {
  return text.split(/`([^`]+)`/).map((part, i) =>
    i % 2 ? el("code", "rounded bg-slate-100 px-1 py-0.5 font-mono text-[0.9em] text-slate-800", part) : document.createTextNode(part),
  );
}

const SEV_STYLE: Record<Severity, { badge: string; banner: string; dot: string }> = {
  high: { badge: "bg-red-100 text-red-800", banner: "bg-sev-high", dot: "bg-sev-high" },
  moderate: { badge: "bg-amber-100 text-amber-900", banner: "bg-sev-moderate", dot: "bg-sev-moderate" },
  info: { badge: "bg-sky-100 text-sky-800", banner: "bg-sev-info", dot: "bg-sev-info" },
  none: { badge: "bg-emerald-100 text-emerald-800", banner: "bg-sev-none", dot: "bg-sev-none" },
};

const HEADLINE: Record<Severity, string> = {
  high: "Keys on this account are weak today",
  moderate: "Quantum-vulnerable keys found",
  info: "Nothing urgent found",
  none: "No public SSH keys found",
};

const badge = (s: Severity) => el("span", `rounded-full px-2.5 py-0.5 text-xs font-semibold ${SEV_STYLE[s].badge}`, SEVERITY_LABEL[s]);

interface KeyRow {
  key: ParsedKey;
  fingerprint: string;
  uses: string[];
  expired: boolean;
}

const SCANNERS: Record<Platform["id"], ((username: string) => Promise<AccountScan>) | undefined> = {
  github: scanGitHubUser,
  gitlab: scanGitLabUser,
};

async function collectKeys(scan: AccountScan): Promise<{ rows: KeyRow[]; unreadable: number }> {
  const byKey = new Map<string, KeyRow>();
  let unreadable = 0;
  const add = async (line: string, use: string, expired: boolean) => {
    const id = line.trim().split(/\s+/).slice(0, 2).join(" ");
    const existing = byKey.get(id);
    if (existing) return void existing.uses.push(use);
    try {
      const key = parseSshPublicKey(line);
      byKey.set(id, { key, fingerprint: await fingerprint(key.blob), uses: [use], expired });
    } catch {
      unreadable++;
    }
  };
  for (const k of scan.keys) await add(k.key, k.use, k.expired ?? false);
  return { rows: [...byKey.values()], unreadable };
}

function stat(label: string, value: string | number) {
  return el("div", "rounded-xl border border-slate-200 bg-white p-4", el("p", "text-sm text-slate-500", label), el("p", "mt-1 text-2xl font-bold", String(value)));
}

function section(title: string, ...children: Child[]) {
  return el("section", "mt-8", el("h2", "text-lg font-bold tracking-tight", title), ...children);
}

function renderReport(platform: Platform, scan: AccountScan, rows: KeyRow[], unreadable: number, report: Report): HTMLElement {
  const { user } = scan;
  const sev = report.overall;

  let avatar: HTMLImageElement | null = null;
  if (user.avatarUrl) {
    avatar = el("img", "size-16 rounded-full border-2 border-white/60 bg-white sm:size-20") as HTMLImageElement;
    avatar.referrerPolicy = "no-referrer";
    avatar.src = user.avatarUrl;
    avatar.alt = `${user.login} avatar`;
  }

  const profile = el("a", "text-sm text-white/90 underline", `View profile on ${platform.name}`);
  profile.setAttribute("href", user.profileUrl);
  profile.setAttribute("rel", "noopener");

  const banner = el(
    "div",
    `flex flex-col gap-4 rounded-2xl p-6 text-white sm:flex-row sm:items-center ${SEV_STYLE[sev].banner}`,
    avatar,
    el(
      "div",
      "min-w-0 flex-1",
      el("p", "text-sm font-semibold tracking-wide text-white/80 uppercase", `Overall: ${SEVERITY_LABEL[sev]}`),
      el("h2", "mt-1 text-2xl font-extrabold sm:text-3xl", HEADLINE[sev]),
      el("p", "mt-1 truncate font-mono", `@${user.login}`, user.name ? ` · ${user.name}` : ""),
      profile,
    ),
  );

  const authCount = rows.filter((r) => r.uses.includes("Authentication")).length;
  const signCount = rows.filter((r) => r.uses.includes("Signing")).length;
  const highCount = rows.filter((r) => !r.expired && assessKey(r.key, platform).severity === "high").length;
  const stats = el(
    "div",
    "mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4",
    stat("Public SSH keys", rows.length),
    stat("Authentication / signing", `${authCount} / ${signCount}`),
    stat("Algorithms", Object.keys(report.algorithms).length),
    stat("High-severity keys", highCount),
  );

  const algorithms =
    report.keyCount > 0 &&
    section(
      "Detected algorithms",
      el(
        "div",
        "mt-3 flex flex-wrap gap-2",
        ...Object.entries(report.algorithms).map(([name, n]) =>
          el("span", "rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-mono text-sm", `${name} × ${n}`),
        ),
      ),
    );

  const findings = section(
    "Findings",
    el(
      "div",
      "mt-3 space-y-3",
      ...[...report.findings]
        .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))
        .map((f) =>
          el(
            "article",
            "rounded-xl border border-slate-200 bg-white p-5",
            el(
              "div",
              "flex flex-wrap items-center gap-2",
              badge(f.severity),
              el("h3", "font-semibold", f.title),
              f.count > 0 && el("span", "text-sm text-slate-500", `${f.count} key${f.count === 1 ? "" : "s"}`),
            ),
            el("p", "mt-2 text-sm leading-relaxed text-slate-700", ...richText(f.detail)),
          ),
        ),
    ),
  );

  const table =
    rows.length > 0 &&
    section(
      "Keys",
      el(
        "div",
        "mt-3 overflow-x-auto rounded-xl border border-slate-200 bg-white",
        el(
          "table",
          "w-full text-left text-sm",
          el(
            "thead",
            "bg-slate-50 text-slate-500",
            el("tr", "", ...["Algorithm", "Used for", "Fingerprint", "Rating"].map((h) => el("th", "px-4 py-2 font-medium", h))),
          ),
          el(
            "tbody",
            "divide-y divide-slate-100",
            ...rows.map((r) => {
              const a = assessKey(r.key, platform);
              const rating = r.expired
                ? [el("span", "rounded-full bg-slate-100 px-2.5 py-0.5 text-xs font-semibold text-slate-600", "Expired"), el("p", "mt-1 min-w-48 text-xs text-slate-500", "Can no longer be used. Not rated.")]
                : [badge(a.severity), el("p", "mt-1 min-w-48 text-xs text-slate-500", a.summary)];
              return el(
                "tr",
                "align-top",
                el("td", "px-4 py-3 font-medium whitespace-nowrap", a.algorithm),
                el("td", "px-4 py-3 whitespace-nowrap text-slate-600", r.uses.join(", ")),
                el("td", "px-4 py-3 font-mono text-xs break-all text-slate-600", r.fingerprint),
                el("td", "px-4 py-3", ...rating),
              );
            }),
          ),
        ),
      ),
      unreadable > 0 && el("p", "mt-2 text-sm text-slate-500", `${unreadable} key(s) could not be read and are not included.`),
      scan.truncated &&
        el("p", "mt-2 text-sm text-slate-500", "This account has 100 or more keys of one kind. Only the first 100 were checked."),
    );

  const recs = section(
    "Recommendations",
    el(
      "ol",
      "mt-3 list-decimal space-y-2 rounded-xl border border-slate-200 bg-white p-5 pl-10 text-sm leading-relaxed text-slate-700",
      ...report.recommendations.map((r) => el("li", "", ...richText(r))),
    ),
  );

  const scope = el(
    "aside",
    "mt-8 rounded-xl border border-slate-200 bg-slate-50 p-5 text-sm leading-relaxed text-slate-600",
    el("h2", "font-semibold text-slate-900", "What this report means"),
    el(
      "p",
      "mt-2",
      "Quantum-vulnerable does not mean broken. No quantum computer today can break these keys. The rating describes risk if a large quantum computer is built.",
    ),
    el(
      "p",
      "mt-2",
      "This scan only covers public SSH keys. It does not see GPG keys, personal access tokens, the security of your devices, or the services you connect to. A clean result does not make an account quantum-safe.",
    ),
    el("p", "mt-2", `Data read from the ${platform.name} API at ${new Date().toLocaleString()}. Nothing was stored.`),
  );

  return el("div", "", banner, stats, algorithms, findings, table, recs, scope);
}

function show(id: "idle" | "loading" | "error" | "report") {
  for (const s of ["idle", "loading", "error", "report"]) document.getElementById(`state-${s}`)!.hidden = s !== id;
}

async function run() {
  const q = new URLSearchParams(location.search).get("q")?.trim().replace(/^@/, "");
  if (!q) return;
  document.querySelector<HTMLInputElement>("#search-input")!.value = q;
  const platform = PLATFORMS[document.getElementById("account-check")!.dataset.platform as Platform["id"]];
  const scanner = SCANNERS[platform.id]!;
  document.title = `@${q} · ${platform.name} check · ${SITE.name}`;
  show("loading");
  try {
    const scan = await scanner(q);
    const { rows, unreadable } = await collectKeys(scan);
    const active = rows.filter((r) => !r.expired);
    const report = buildReport(active.map((r) => r.key), platform, { unreadable, expired: rows.length - active.length });
    document.getElementById("state-report")!.replaceChildren(renderReport(platform, scan, rows, unreadable, report));
    show("report");
  } catch (e) {
    const message = e instanceof ScanError ? e.message : "Something went wrong while reading the keys.";
    document.querySelector("#state-error [data-error-message]")!.textContent = message;
    show("error");
  }
}

run();
