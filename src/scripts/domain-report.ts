// Runs the DNSSEC check for #q=<domain> and renders the report.

import { SEVERITY_LABEL, weakToday, type Severity } from "../lib/assess";
import { lookupDomain, normalizeDomain } from "../lib/dns";
import { algorithmLabel, assessDnskey, buildDomainReport, keyLabel, type DomainReport } from "../lib/dnssec";
import { ScanError } from "../lib/scan";
import { SITE } from "../config/site";
import { aboutReport, badge, el, findingCards, onQuery, ratingNote, recommendationList, section, SEV_STYLE, show, stat } from "./ui";

type Facts = Awaited<ReturnType<typeof lookupDomain>>;

const HEADLINE: Record<Severity, string> = {
  high: "Weak or deprecated DNSSEC keys",
  moderate: "Quantum-vulnerable DNSSEC keys",
  info: "Nothing to rate",
  none: "No findings",
};

/** Link to the website (TLS) check for the same name, which covers what this check does not. */
function websiteLink(host: string): HTMLElement {
  const a = el("a", "font-medium text-slate-900 underline underline-offset-2", `Check ${host} with the website check`);
  a.setAttribute("href", `/check/websites/#q=${encodeURIComponent(host)}`);
  return a;
}

function render(f: Facts, report: DomainReport): HTMLElement {
  const sev = report.overall;
  const status = f.keys.length === 0 ? (f.validationError ? "Failing" : "Not enabled") : f.validationError ? "Failing" : f.validated ? "Enabled" : "Not in effect";
  const headline = f.keys.length === 0 && !f.validationError ? "DNSSEC is not enabled" : sev === "high" && !weakToday(report.findings) ? "DNSSEC keys the U.S. government says to replace quickly" : HEADLINE[sev];

  const banner = el(
    "div",
    `rounded-2xl p-6 text-white ${SEV_STYLE[sev].banner}`,
    el("p", "text-sm font-semibold tracking-wide text-white/80 uppercase", `Overall: ${SEVERITY_LABEL[sev]}`),
    el("h2", "mt-1 text-2xl font-extrabold sm:text-3xl", headline),
    ratingNote(sev),
    el("p", "mt-1 font-mono break-all", f.zone),
    f.zone !== f.query && el("p", "mt-1 text-sm text-white/85", `${f.query} is part of the ${f.zone} zone, so we checked that zone.`),
  );

  const algs = [...new Set(f.keys.map((k) => k.algorithm))];
  const stats = el(
    "div",
    "mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3",
    stat("DNSSEC", status),
    stat("Keys", f.keys.length),
    stat("Algorithms", algs.length ? algs.map(algorithmLabel).join(", ") : "None", algs.length > 0),
  );

  const findings = section("Findings", findingCards(report.findings));

  const table =
    f.keys.length > 0 &&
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
            el("tr", "", ...["Role", "Algorithm", "Key tag", "Rating"].map((h) => el("th", "px-4 py-2 font-medium", h))),
          ),
          el(
            "tbody",
            "divide-y divide-slate-100",
            ...f.keys.map((k) => {
              const a = assessDnskey(k);
              return el(
                "tr",
                "align-top",
                el("td", "px-4 py-3 whitespace-nowrap", k.role === "KSK" ? "Key-signing key" : "Zone-signing key"),
                el("td", "px-4 py-3 font-medium whitespace-nowrap", keyLabel(k)),
                el("td", "px-4 py-3 font-mono text-slate-600", String(k.keyTag)),
                el("td", "px-4 py-3", badge(a.severity), el("p", "mt-1 min-w-48 text-xs text-slate-500", a.summary)),
              );
            }),
          ),
        ),
      ),
      el("p", "mt-2 text-sm text-slate-500", "A zone can publish extra keys during a key change, so not every key here is in active use."),
    );

  const recs = report.recommendations.length > 0 && section("Recommendations", recommendationList(report.recommendations));

  const scope = aboutReport(
    el(
      "p",
      "mt-2",
      "Quantum-vulnerable does not mean broken. No quantum computer today can forge these signatures. This check covers DNSSEC only; it does not look at the website's HTTPS certificate or key exchange. ",
      websiteLink(f.query),
      ".",
    ),
    el("p", "mt-2", `Looked up through Google Public DNS at ${new Date().toLocaleString()}. The result was not stored.`),
  );

  return el("div", "", banner, stats, findings, table, recs, scope);
}

async function run(raw: string, stale: () => boolean) {
  const domain = normalizeDomain(raw);
  document.title = `${domain ?? raw} · Domain check · ${SITE.name}`;
  show("loading");
  try {
    if (!domain) throw new ScanError("invalid", "That is not a valid domain name.");
    const facts = await lookupDomain(domain);
    if (stale()) return;
    document.getElementById("state-report")!.replaceChildren(render(facts, buildDomainReport(facts)));
    show("report");
  } catch (e) {
    if (stale()) return;
    document.querySelector("#state-error [data-error-message]")!.textContent =
      e instanceof ScanError ? e.message : "Something went wrong while looking up the domain.";
    show("error");
  }
}

onQuery(run);
