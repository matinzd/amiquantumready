// Runs the SSH server check for ?q=<host> through POST /api/ssh/ and renders the report.

import { SEVERITY_LABEL, type Severity } from "../lib/assess";
import { normalizeHost, type NetErrorKind } from "../lib/net/host";
import { buildSshServerReport, rateCipher, rateHostKey, rateKex, rateMac, type Mark, type Rated, type SshServerReport } from "../lib/ssh/rating";
import type { SshServerResult } from "../lib/ssh/server";
import { SITE } from "../config/site";
import { el, findingCards, recommendationList, section, SEV_STYLE, show, stat } from "./ui";

const PORT_NOTE = "This check only tries port 22, so a server on another port cannot be checked.";

const ERRORS: Partial<Record<NetErrorKind, string>> = {
  blocked: "This host points to a private or reserved address (for example a home or office network), so we do not connect to it.",
  "not-found": "This name has no IPv4 or IPv6 address in DNS. Check the spelling.",
  refused: `The server refused the connection on port 22. It may not run SSH, or SSH runs on another port. ${PORT_NOTE}`,
  timeout: `The server did not answer on port 22 in time. A firewall may block the port, or SSH runs on another port. ${PORT_NOTE}`,
};
const FALLBACK = "Something went wrong while checking the server. Try again later.";

class CheckError extends Error {}

const MARK: Record<Mark, { label: string; style: string } | null> = {
  "post-quantum": { label: "Post-quantum hybrid", style: "bg-emerald-100 text-emerald-800" },
  "quantum-vulnerable": { label: "Quantum-vulnerable", style: "bg-amber-100 text-amber-900" },
  legacy: { label: "Legacy", style: "bg-red-100 text-red-800" },
  signal: { label: "Protocol extension", style: "bg-slate-100 text-slate-600" },
  unknown: { label: "Not recognized", style: "bg-slate-100 text-slate-600" },
  ok: null,
};

function headline(report: SshServerReport): string {
  const pq = report.pqKex.length > 0;
  switch (report.overall) {
    case "high":
      return "Weak or deprecated algorithms offered";
    case "moderate":
      return pq ? "Post-quantum key exchange, quantum-vulnerable host keys" : "No post-quantum key exchange";
    case "info":
      return pq ? "Post-quantum key exchange available" : "Nothing to rate";
    default:
      return "No findings";
  }
}

function algorithmList(title: string, rated: Rated[], note?: string): HTMLElement {
  return el(
    "div",
    "rounded-xl border border-slate-200 bg-white p-5",
    el("h3", "font-semibold", title),
    note && el("p", "mt-1 text-sm text-slate-500", note),
    rated.length === 0
      ? el("p", "mt-2 text-sm text-slate-500", "None offered.")
      : el(
          "ul",
          "mt-3 space-y-2",
          ...rated.map((r) => {
            const mark = MARK[r.mark];
            // A Legacy mark that is only Informational gets the calmer color.
            const style = r.mark === "legacy" && r.severity === "info" ? "bg-sky-100 text-sky-800" : mark?.style;
            return el(
              "li",
              "flex flex-wrap items-center gap-2 text-sm",
              el("code", "rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[0.9em] break-all text-slate-800", r.name),
              mark && el("span", `rounded-full px-2 py-0.5 text-xs font-semibold ${style}`, mark.label),
            );
          }),
        ),
  );
}

function render(host: string, r: SshServerResult, report: SshServerReport): HTMLElement {
  const sev: Severity = report.overall;
  const banner = el(
    "div",
    `rounded-2xl p-6 text-white ${SEV_STYLE[sev].banner}`,
    el("p", "text-sm font-semibold tracking-wide text-white/80 uppercase", `Overall: ${SEVERITY_LABEL[sev]}`),
    el("h2", "mt-1 text-2xl font-extrabold sm:text-3xl", headline(report)),
    el("p", "mt-1 font-mono break-all", `${host} (port 22)`),
  );

  const stats = el(
    "div",
    "mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3",
    stat("Post-quantum key exchange", report.pqKex.length > 0 ? "Offered" : "Not offered"),
    stat("Server software", r.software, true),
    stat("Host key algorithms", r.hostKey.length),
  );

  const algorithms = section(
    "Offered algorithms",
    el(
      "p",
      "mt-1 text-sm text-slate-500",
      "The server lists what it supports. The client picks one from each list, usually the first one that both sides support.",
    ),
    el(
      "div",
      "mt-3 grid gap-3 md:grid-cols-2",
      algorithmList("Key exchange", r.kex.map(rateKex), "Protects the session keys. This is what matters for recorded traffic."),
      algorithmList(
        "Host key algorithms",
        r.hostKey.map(rateHostKey),
        "How the server proves its identity. This list shows the algorithms, not the key itself, so the key size (for example RSA bits) is not known.",
      ),
      algorithmList("Ciphers", r.ciphers.map(rateCipher)),
      algorithmList("MACs", r.macs.map(rateMac)),
    ),
  );

  const scope = el(
    "aside",
    "mt-8 rounded-xl border border-slate-200 bg-slate-50 p-5 text-sm leading-relaxed text-slate-600",
    el("h2", "font-semibold text-slate-900", "What this report means"),
    el(
      "p",
      "mt-2",
      "Quantum-vulnerable does not mean broken. No quantum computer today can break these algorithms. This report shows what the server offers on port 22. It does not show which methods a given client uses, and it does not look at user keys.",
    ),
    el("p", "mt-2", `Checked by our server at ${new Date().toLocaleString()}. The result was not stored.`),
  );

  return el(
    "div",
    "",
    banner,
    stats,
    section("Findings", findingCards(report.findings)),
    algorithms,
    report.recommendations.length > 0 && section("Recommendations", recommendationList(report.recommendations)),
    scope,
  );
}

async function check(host: string): Promise<SshServerResult> {
  let res: Response;
  try {
    res = await fetch("/api/ssh/", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ host }) });
  } catch {
    throw new CheckError("Could not reach our server. Check your connection and try again.");
  }
  const body = (await res.json().catch(() => null)) as { result?: SshServerResult; error?: { kind: NetErrorKind; message: string } } | null;
  if (body?.result) return body.result;
  const e = body?.error;
  throw new CheckError((e && (ERRORS[e.kind] ?? (e.kind === "internal" ? FALLBACK : e.message))) || FALLBACK);
}

async function run() {
  const raw = new URLSearchParams(location.search).get("q")?.trim();
  if (!raw) return;
  document.querySelector<HTMLInputElement>("#search-input")!.value = raw;
  // People often paste "git@github.com"; the user name is not part of the host.
  const host = normalizeHost(raw.replace(/^[^@\s/]+@/, ""));
  document.title = `${host ?? raw} · SSH server check · ${SITE.name}`;
  show("loading");
  try {
    if (!host) throw new CheckError("Enter a hostname or public IP address such as ssh.example.com, without ssh:// or a port.");
    const result = await check(host);
    document.getElementById("state-report")!.replaceChildren(render(host, result, buildSshServerReport(result)));
    show("report");
  } catch (e) {
    document.querySelector("#state-error [data-error-message]")!.textContent = e instanceof CheckError ? e.message : FALLBACK;
    show("error");
  }
}

run();
