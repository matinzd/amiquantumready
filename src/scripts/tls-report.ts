// Runs the website TLS check for #q=<host> through our server function and
// renders the report.

import { SEVERITY_LABEL, type Severity } from "../lib/assess";
import { normalizeHost, type NetErrorKind } from "../lib/net/host";
import {
  assessCert,
  buildTlsReport,
  keyExchangeLabel,
  keyLabel,
  protocolLabel,
  signatureLabel,
  type KeyExchange,
  type TlsFacts,
  type TlsReport,
} from "../lib/tls/assess";
import { SITE } from "../config/site";
import { badge, el, findingCards, onQuery, recommendationList, section, SEV_STYLE, show, stat } from "./ui";

const ERRORS: Partial<Record<NetErrorKind, string>> = {
  invalid: "Enter a hostname such as example.com, without https:// or a port.",
  blocked: "This host points to a private or reserved address, such as a home or company network, so we do not connect to it.",
  "not-found": "This name has no address in DNS. Check the spelling.",
  refused: "The server refused a connection on port 443. The site may not support HTTPS.",
  timeout: "The server did not answer within 8 seconds.",
  internal: "Something went wrong on our side. Try again later.",
};
const GENERIC = "Something went wrong while checking the website. Try again later.";

class CheckError extends Error {}

const HEADLINE: Record<KeyExchange, string> = {
  pq: "Uses post-quantum key exchange",
  classical: "No post-quantum key exchange",
  unknown: "Key exchange not known",
};

const date = (iso: string) => new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
const code = (text: string) => el("code", "font-mono text-[0.9em]", text);

function render(host: string, f: TlsFacts, r: TlsReport): HTMLElement {
  const sev: Severity = r.overall;
  const banner = el(
    "div",
    `rounded-2xl p-6 text-white ${SEV_STYLE[sev].banner}`,
    el("p", "text-sm font-semibold tracking-wide text-white/80 uppercase", `Overall: ${SEVERITY_LABEL[sev]}`),
    el("h2", "mt-1 text-2xl font-extrabold sm:text-3xl", sev === "high" ? "Weak or deprecated TLS settings" : HEADLINE[r.keyExchange]),
    el("p", "mt-1 font-mono break-all", host),
  );

  const stats = el(
    "div",
    "mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3",
    stat("Key exchange", keyExchangeLabel(f), true),
    stat("TLS version", protocolLabel(f.protocol), true),
    stat("Cipher suite", f.cipher, true),
  );

  const th = (h: string) => el("th", "px-4 py-2 font-medium", h);
  const table =
    f.certificates.length > 0 &&
    section(
      "Certificate chain",
      el(
        "div",
        "mt-3 overflow-x-auto rounded-xl border border-slate-200 bg-white",
        el(
          "table",
          "w-full text-left text-sm",
          el("thead", "bg-slate-50 text-slate-500", el("tr", "", ...["Certificate", "Public key", "Signature", "Valid", "Rating"].map(th))),
          el(
            "tbody",
            "divide-y divide-slate-100",
            ...f.certificates.map((c, i) => {
              const a = assessCert(c);
              return el(
                "tr",
                "align-top",
                el(
                  "td",
                  "px-4 py-3",
                  el("p", "font-medium break-words", c.subject),
                  el("p", "mt-0.5 text-xs text-slate-500", i === 0 ? "Server certificate" : "Intermediate", `, issued by ${c.issuer}`),
                ),
                el("td", "px-4 py-3 whitespace-nowrap", code(keyLabel(c))),
                el("td", "px-4 py-3 whitespace-nowrap", code(signatureLabel(c))),
                el("td", "px-4 py-3 whitespace-nowrap text-slate-600", `${date(c.validFrom)} to ${date(c.validTo)}`),
                el("td", "px-4 py-3", badge(a.severity), el("p", "mt-1 min-w-48 text-xs text-slate-500", a.summary)),
              );
            }),
          ),
        ),
      ),
      el(
        "p",
        "mt-2 text-sm text-slate-500",
        "The certificates the server sent, server certificate first. Root certificates are left out, because browsers already have them. The signature on each certificate was made by its issuer.",
      ),
    );

  const scope = el(
    "aside",
    "mt-8 rounded-xl border border-slate-200 bg-slate-50 p-5 text-sm leading-relaxed text-slate-600",
    el("h2", "font-semibold text-slate-900", "What this report means"),
    el(
      "p",
      "mt-2",
      "Quantum-vulnerable does not mean broken. No quantum computer today can break this key exchange or forge these certificates. The report shows what the server chose for one connection from our server on port 443. Other ports, other servers behind the same name, and other clients can get different results.",
    ),
    el("p", "mt-2", `Checked at ${new Date().toLocaleString()}. The result was not stored.`),
  );

  return el(
    "div",
    "",
    banner,
    stats,
    section("Findings", findingCards(r.findings)),
    table,
    section("Recommendations", recommendationList(r.recommendations)),
    scope,
  );
}

async function check(host: string): Promise<TlsFacts> {
  let res: Response;
  try {
    res = await fetch("/api/tls/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host }),
      // The page URL holds no host (it is in the fragment), but send no Referer at all.
      referrerPolicy: "no-referrer",
    });
  } catch {
    throw new CheckError("Could not reach our server. Check your connection and try again.");
  }
  // A platform error page (for example a gateway timeout) is not JSON.
  const body = (await res.json().catch(() => null)) as { result?: TlsFacts; error?: { kind: NetErrorKind; message: string } } | null;
  if (body?.result) return body.result;
  if (body?.error) throw new CheckError(ERRORS[body.error.kind] ?? body.error.message);
  throw new CheckError(GENERIC);
}

async function run(raw: string, stale: () => boolean) {
  const host = normalizeHost(raw);
  document.title = `${host ?? raw} · Website check · ${SITE.name}`;
  show("loading");
  try {
    if (!host) throw new CheckError(ERRORS.invalid);
    const facts = await check(host);
    if (stale()) return;
    document.getElementById("state-report")!.replaceChildren(render(host, facts, buildTlsReport(facts)));
    show("report");
  } catch (e) {
    if (stale()) return;
    document.querySelector("#state-error [data-error-message]")!.textContent = e instanceof CheckError ? e.message : GENERIC;
    show("error");
  }
}

onQuery(run);
