// Small DOM helpers shared by the client-side reports. All text is inserted
// with text nodes, never as HTML, so API data cannot inject markup.

import { SEVERITY_LABEL, type Severity } from "../lib/assess";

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
