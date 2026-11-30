// Runs the email PGP key check for ?q=<email> and renders the report.

import { SEVERITY_LABEL, type Severity } from "../lib/assess";
import { lookupEmailKey } from "../lib/keyserver";
import { buildPgpReport, pgpKeyLabel } from "../lib/openpgp";
import { ScanError } from "../lib/scan";
import { SITE } from "../config/site";
import { el, findingCards, pgpTable, readCerts, recommendationList, section, SEV_STYLE, show, stat } from "./ui";

const HEADLINE: Record<Severity, string> = {
  high: "Weak or deprecated PGP keys",
  moderate: "Quantum-vulnerable PGP key",
  info: "Nothing to rate",
  none: "Post-quantum PGP key",
};

async function run() {
  const email = new URLSearchParams(location.search).get("q")?.trim();
  if (!email) return;
  document.querySelector<HTMLInputElement>("#search-input")!.value = email;
  document.title = `${email} · Email check · ${SITE.name}`;
  show("loading");
  try {
    const { certs, unreadable } = await readCerts([{ armored: await lookupEmailKey(email) }]);
    if (certs.length === 0) throw new ScanError("api", "keys.openpgp.org returned a key we could not read.");
    const keys = certs.flatMap((c) => c.keys);
    const report = buildPgpReport(keys, { unreadable });
    const sev = report.overall;

    const banner = el(
      "div",
      `rounded-2xl p-6 text-white ${SEV_STYLE[sev].banner}`,
      el("p", "text-sm font-semibold tracking-wide text-white/80 uppercase", `Overall: ${SEVERITY_LABEL[sev]}`),
      el("h2", "mt-1 text-2xl font-extrabold sm:text-3xl", HEADLINE[sev]),
      el("p", "mt-1 font-mono break-all", email),
    );
    const stats = el(
      "div",
      "mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3",
      stat("Primary key", pgpKeyLabel(keys[0]), true),
      stat("Subkeys", keys.length - 1),
      stat("Algorithms", new Set(keys.map(pgpKeyLabel)).size),
    );
    const scope = el(
      "aside",
      "mt-8 rounded-xl border border-slate-200 bg-slate-50 p-5 text-sm leading-relaxed text-slate-600",
      el("h2", "font-semibold text-slate-900", "What this report means"),
      el(
        "p",
        "mt-2",
        "Quantum-vulnerable does not mean broken. No quantum computer today can break these keys. For encryption keys, the risk is that messages recorded today could be decrypted later.",
      ),
      el("p", "mt-2", `Key read from keys.openpgp.org at ${new Date().toLocaleString()}. Nothing was stored.`),
    );
    document
      .getElementById("state-report")!
      .replaceChildren(
        el(
          "div",
          "",
          banner,
          stats,
          section("Findings", findingCards(report.findings)),
          section("Keys", pgpTable(certs)),
          report.recommendations.length > 0 && section("Recommendations", recommendationList(report.recommendations)),
          scope,
        ),
      );
    show("report");
  } catch (e) {
    document.querySelector("#state-error [data-error-message]")!.textContent =
      e instanceof ScanError ? e.message : "Something went wrong while reading the key.";
    show("error");
  }
}

run();
