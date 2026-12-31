// Runs the browser check on page load and renders the result.

import { SEVERITY_LABEL } from "../lib/assess";
import { checkBrowser, type BrowserResult } from "../lib/browser";
import { el, ratingNote, richText, section, SEV_STYLE, show, stat } from "./ui";

const ADVICE: Record<BrowserResult["severity"], string[]> = {
  none: [
    "This result is for your connection to Cloudflare's test server. Other websites get this protection only if their servers support it too.",
    "It protects the privacy of your traffic. It does not change the certificates that websites use to prove who they are, which are still quantum-vulnerable.",
  ],
  info: ["Update your browser to get the standard ML-KEM version."],
  moderate: [
    "Update your browser. Post-quantum key exchange is on by default in Chrome and Edge 131 or later, Firefox 132 or later on desktop, and Safari on iOS 26 and macOS 26.",
    "If your browser is up to date, a VPN, company network proxy or antivirus that inspects HTTPS traffic may replace it with a classic connection. Try another network to compare.",
  ],
  high: [
    "Update your browser. Post-quantum key exchange is on by default in Chrome and Edge 131 or later, Firefox 132 or later on desktop, and Safari on iOS 26 and macOS 26.",
    "If your browser is up to date, a VPN, company network proxy or antivirus that inspects HTTPS traffic may replace it with a classic connection. Try another network to compare.",
  ],
};

function render(r: BrowserResult): HTMLElement {
  const banner = el(
    "div",
    `rounded-2xl p-6 text-white ${SEV_STYLE[r.severity].banner}`,
    el("p", "text-sm font-semibold tracking-wide text-white/80 uppercase", `Overall: ${SEVERITY_LABEL[r.severity]}`),
    el("h2", "mt-1 text-2xl font-extrabold sm:text-3xl", r.title),
    ratingNote(r.severity),
  );
  const stats = el(
    "div",
    "mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3",
    stat("Key exchange", r.kex, true),
    stat("TLS version", r.tls, true),
    stat("HTTP version", r.http, true),
  );
  const detail = el("p", "mt-6 leading-relaxed text-slate-700", ...richText(r.detail));
  const advice = section(
    r.severity === "none" ? "What this means" : "What to do",
    el(
      "ul",
      "mt-3 list-disc space-y-2 rounded-xl border border-slate-200 bg-white p-5 pl-10 text-sm leading-relaxed text-slate-700",
      ...ADVICE[r.severity].map((t) => el("li", "", t)),
    ),
  );
  const again = el("button", "mt-6 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-semibold hover:bg-slate-50", "Run the check again");
  again.addEventListener("click", run);
  const scope = el(
    "aside",
    "mt-8 rounded-xl border border-slate-200 bg-slate-50 p-5 text-sm leading-relaxed text-slate-600",
    el("h2", "font-semibold text-slate-900", "About this check"),
    el(
      "p",
      "mt-2",
      "Your browser connected to pq.cloudflareresearch.com, a test server run by Cloudflare Research, and we read which key exchange that connection used. Like any website, Cloudflare sees your IP address. We do not receive or store the result.",
    ),
    el("p", "mt-2", `Checked at ${new Date().toLocaleString()}.`),
  );
  return el("div", "", banner, stats, detail, advice, again, scope);
}

async function run() {
  show("loading");
  try {
    document.getElementById("state-report")!.replaceChildren(render(await checkBrowser()));
    show("report");
  } catch {
    document.querySelector("#state-error [data-error-message]")!.textContent =
      "Could not reach Cloudflare's test server. A content blocker, firewall or network problem may be stopping the request.";
    show("error");
  }
}

run();
