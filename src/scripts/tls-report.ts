// Runs the website TLS check for #q=<host> through our server function and
// renders the report.

import { SEVERITY_LABEL, type Severity } from "../lib/assess";
import { normalizeHost, readCheckResponse, RATE_LIMITED_MESSAGE, type NetErrorKind } from "../lib/net/host";
import {
  assessCert,
  buildTlsReport,
  chromeP256,
  isP256Ca,
  type ChromeP256,
  keyExchangeLabel,
  keyLabel,
  protocolLabel,
  signatureLabel,
  validity,
  type CertInfo,
  type CertRole,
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

const ROLE: Record<CertRole, string> = { root: "Root", intermediate: "Intermediate", server: "Server certificate" };

function sourceTag(c: CertInfo): string {
  if (c.source === "trust-store") return "From our trust store";
  if (c.role !== "root") return "Sent by the server";
  return c.inTrustStore ? "Sent by the server, also in our trust store" : "Sent by the server, not in our trust store";
}

function validityNote(c: CertInfo): HTMLElement | false {
  const state = validity(c, new Date());
  if (state === "valid") return false;
  const days = Math.max(0, Math.ceil((Date.parse(c.validTo) - Date.now()) / 86_400_000));
  const [style, text] =
    state === "expired"
      ? ["bg-red-100 text-red-800", "Expired"]
      : state === "not-yet-valid"
        ? ["bg-red-100 text-red-800", "Not valid yet"]
        : ["bg-amber-100 text-amber-900", `Expires in ${days} day${days === 1 ? "" : "s"}`];
  return el("span", `ml-2 inline-block rounded-full px-2 py-0.5 text-xs font-semibold ${style}`, text);
}

/** Hides decoration from screen readers. */
const decor = (node: HTMLElement) => (node.setAttribute("aria-hidden", "true"), node);

/** One row of a certificate's facts. */
const fact = (term: string, ...value: (Node | string | false)[]) =>
  el("div", "contents", el("dt", "text-slate-500", term), el("dd", "min-w-0 break-words text-slate-800", ...value));

/** "Read more" link to the news item about the change. The page sets its URL with newsHref. */
function newsLink(): HTMLElement | false {
  const href = document.getElementById("state-report")?.dataset.chromeNews;
  if (!href) return false;
  const a = el("a", "mt-3 inline-block text-sm font-semibold text-slate-900 underline underline-offset-2", "Read more about the Chrome change");
  a.setAttribute("href", href);
  return a;
}

/** Warning style for the Chrome P-256 deadline. It is not a quantum severity, so it does not use those colors. */
const WARN = "bg-orange-100 text-orange-950 ring-1 ring-inset ring-orange-300";

function certCard(c: CertInfo, selfSignedLeaf: boolean, chrome: ChromeP256): HTMLElement {
  const a = assessCert(c);
  const role = selfSignedLeaf ? "Server certificate, self-signed" : ROLE[c.role];
  const signature =
    c.role === "root"
      ? el("span", "", code(signatureLabel(c)), c.inTrustStore ? " self-signature, not used for trust" : " self-signature")
      : selfSignedLeaf
        ? el("span", "", code(signatureLabel(c)), " self-signature")
        : code(signatureLabel(c));
  return el(
    "article",
    "min-w-0 rounded-xl border border-slate-200 bg-white p-4 sm:p-5",
    el(
      "div",
      "flex flex-wrap items-center gap-2",
      el("h3", "min-w-0 flex-1 basis-56", el("span", "block text-sm text-slate-500", role, el("span", "sr-only", ":")), el("span", "block font-semibold break-words", c.subject)),
      badge(a.severity),
    ),
    el(
      "p",
      "mt-2 flex flex-wrap gap-2",
      el("span", "inline-block rounded-full border border-slate-300 px-2 py-0.5 text-xs text-slate-600", sourceTag(c)),
      chrome.status === "affected" &&
        isP256Ca(c) &&
        el(
          "span",
          `inline-block rounded-full px-2 py-0.5 text-xs font-semibold ${WARN}`,
          chrome.enforced ? "P-256 CA key: Chrome's planned distrust date has passed" : "P-256 CA key: Chrome distrust from March 15, 2027",
        ),
    ),
    el(
      "dl",
      "mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-sm",
      c.role !== "root" && !selfSignedLeaf && fact("Signed by", c.issuer),
      fact("Public key", code(keyLabel(c))),
      fact("Signature", signature),
      fact("Valid", `${date(c.validFrom)} to ${date(c.validTo)}`, validityNote(c)),
    ),
    el("p", "mt-3 text-xs leading-relaxed text-slate-500", a.summary),
  );
}

/** The chain as an ordered list from the root down to the server certificate. */
function chainList(f: TlsFacts, chrome: ChromeP256): HTMLElement {
  const certs = [...f.certificates].reverse();
  const selfSignedLeaf = f.rootFound && f.certificates.length === 1;
  const top = f.certificates[f.certificates.length - 1];
  const items: { card: HTMLElement; node: string }[] = [];
  if (!f.rootFound && top) {
    items.push({
      node: "border-dashed border-slate-400 bg-white",
      card: el(
        "div",
        "rounded-xl border border-dashed border-slate-400 bg-slate-50 p-4 text-sm text-slate-700 sm:p-5",
        el("h3", "font-semibold text-slate-900", f.authorized ? "Root not shown" : "Root not found"),
        el(
          "p",
          "mt-1",
          f.authorized
            ? `We could not rebuild the path up to the root above ${top.subject}.`
            : `The root that signed ${top.subject} is not in our trust store, and the server did not send it. Browsers may not trust this chain.`,
        ),
      ),
    });
  }
  for (const c of certs) {
    items.push({ node: c.role === "root" ? "border-ink bg-ink" : "border-ink bg-white", card: certCard(c, selfSignedLeaf, chrome) });
  }
  const list = el(
    "ol",
    "mt-3",
    ...items.map(({ card, node }, i) => {
      const last = i === items.length - 1;
      const dashed = !f.rootFound && i === 0;
      return el(
        "li",
        "relative pl-8",
        // The spine and node are decoration; the "Signed by" row carries the relation for screen readers.
        decor(el("span", `absolute top-0 left-3 w-px ${dashed ? "border-l border-dashed border-slate-400" : "bg-slate-300"} ${last ? "h-6" : "bottom-0"}`)),
        decor(el("span", `absolute top-6 left-3 size-3 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 ${node}`)),
        card,
        !last &&
          decor(
            el(
              "div",
              "flex h-10 items-center gap-2 text-xs text-slate-500",
              el("span", "absolute left-3 -translate-x-1/2 bg-[#f6f7f9] py-0.5 leading-none text-slate-400", "\u2193"),
              el("span", "", dashed ? "would have signed" : "signed"),
            ),
          ),
      );
    }),
  );
  list.setAttribute("aria-label", "Certificate chain, from the root to the server certificate");
  return list;
}

function render(host: string, f: TlsFacts, r: TlsReport): HTMLElement {
  const sev: Severity = r.overall;
  const banner = el(
    "div",
    `rounded-2xl p-6 text-white ${SEV_STYLE[sev].banner}`,
    el("p", "text-sm font-semibold tracking-wide text-white/80 uppercase", `Overall: ${SEVERITY_LABEL[sev]}`),
    el("h2", "mt-1 text-2xl font-extrabold sm:text-3xl", sev === "high" ? "Weak or deprecated TLS settings" : HEADLINE[r.keyExchange]),
    el("p", "mt-1 font-mono break-all", host),
  );

  const chrome = chromeP256(f, new Date());
  const affected = chrome.status === "affected";
  const stats = el(
    "div",
    "mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3",
    stat("Key exchange", keyExchangeLabel(f), true),
    stat("TLS version", protocolLabel(f.protocol), true),
    stat("Cipher suite", f.cipher, true),
    el(
      "div",
      `rounded-xl border p-4 sm:col-span-3 ${affected ? "border-orange-300 bg-orange-50" : "border-slate-200 bg-white"}`,
      el("p", "text-sm text-slate-500", "Chrome"),
      el("p", "mt-1 font-bold break-words", chrome.label),
      chrome.status !== "affected" && el("p", "mt-1 text-xs text-slate-500", chrome.detail),
    ),
  );

  const chromeSection =
    affected &&
    section(
      "Chrome and P-256 CA keys",
      el(
        "article",
        "mt-3 rounded-xl border border-orange-300 bg-white p-5",
        el(
          "div",
          "flex flex-wrap items-center gap-2",
          el("span", `rounded-full px-2.5 py-0.5 text-xs font-semibold ${WARN}`, chrome.enforced ? "Chrome's planned date has passed" : "Action needed by March 15, 2027"),
          el("h3", "font-semibold", chrome.enforced ? "CA keys that Chrome 164 and later are expected to reject" : "CA keys that Chrome will stop trusting"),
        ),
        el("p", "mt-2 text-sm leading-relaxed text-slate-700", chrome.detail),
        el("p", "mt-2 text-sm leading-relaxed font-medium text-slate-900", chrome.recommendation),
        newsLink(),
      ),
    );

  const trustedRoot = f.certificates.some((c) => c.role === "root" && c.inTrustStore);
  const table = section(
    "Certificate chain",
    chainList(f, chrome),
    f.unused.length > 0 &&
      el(
        "p",
        "mt-3 text-sm text-slate-600",
        `The server also sent ${f.unused.map((u) => `${u.subject} (signed by ${u.issuer})`).join(", ")}. ${f.unused.length === 1 ? "It is" : "They are"} not on this path, so ${f.unused.length === 1 ? "it is" : "they are"} not rated. Servers often send such certificates so that older clients can reach a root they know.`,
      ),
    el(
      "p",
      "mt-2 text-sm text-slate-500",
      "Read from the top: each certificate signs the one below it.",
      trustedRoot && " The root is trusted because it is in the trust store, so its own signature is not used.",
      " Our server rebuilt this path from the certificates the server sent and the trust store in Node.js (the Mozilla list), the same way OpenSSL does.",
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
    chromeSection,
    section("Findings", findingCards(r.findings)),
    table,
    section("Recommendations", recommendationList(chrome.recommendation ? [chrome.recommendation, ...r.recommendations] : r.recommendations)),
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
  const out = await readCheckResponse<TlsFacts>(res);
  if ("result" in out) return out.result;
  if (out.kind === "rate-limited") throw new CheckError(RATE_LIMITED_MESSAGE);
  if (out.kind === "unknown") throw new CheckError(GENERIC);
  throw new CheckError(ERRORS[out.kind] ?? out.message ?? GENERIC);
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
