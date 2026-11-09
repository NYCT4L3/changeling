// Small shared pieces for the list/detail screens: filter chips, the
// "no run" card, a pager. el() only.

import { el } from "./dom.js";
import { filtersToQuery } from "./filters.js";

export function hrefWith(base, filters) {
  const q = filtersToQuery(filters);
  return q ? `${base}?${q}` : base;
}

// One removable chip per active filter ("verdict: FLAGGED ×").
export function activeChips(filters, base, go) {
  const keys = Object.keys(filters);
  if (!keys.length) return null;
  return el("div", { class: "chips" }, el("span", { class: "k" }, "Filters:"),
    keys.map((key) => {
      const rest = { ...filters };
      delete rest[key];
      return el("button", { type: "button", class: "chip", "aria-pressed": "true", title: "Remove this filter",
                            on: { click: () => go(hrefWith(base, rest)) } }, `${key}: ${filters[key]} ×`);
    }),
    keys.length > 1 ? el("button", { type: "button", class: "chip", on: { click: () => go(base) } }, "clear all") : null);
}

// A toggle group: [{value, n}] chips; clicking sets/unsets filters[key].
// `filters`: the active filters, or a function returning them at click time
// (the Flows screen passes one, so a search still being typed is kept).
export function chipGroup(label, key, counts, filters, base, go, display = (v) => v) {
  if (!counts.length) return null;
  const current = () => (typeof filters === "function" ? filters() : filters);
  const initial = current();
  return el("div", { class: "chips", role: "group", "aria-label": label }, el("span", { class: "k" }, `${label}:`),
    counts.map(({ value, n }) => {
      const on = initial[key] === String(value);
      const click = () => {
        const next = { ...current() };
        if (on) delete next[key]; else next[key] = String(value);
        go(hrefWith(base, next));
      };
      return el("button", { type: "button", class: "chip", "aria-pressed": on ? "true" : "false", on: { click } },
        `${display(value)} (${n})`);
    }));
}

export function noRunCard(ctx) {
  return el("section", { class: "card" }, el("p", { class: "headline" }, "No run yet."),
    el("button", { type: "button", class: "primary", on: { click: () => ctx.go("#/run") } }, "Start a run"));
}

export function pager(p, onPage) {
  if (p.pages <= 1) return null;
  return el("div", { class: "pager" },
    el("button", { type: "button", disabled: p.page <= 1, on: { click: () => onPage(p.page - 1) } }, "‹ prev"),
    `page ${p.page} of ${p.pages} (${p.total} rows)`,
    el("button", { type: "button", disabled: p.page >= p.pages, on: { click: () => onPage(p.page + 1) } }, "next ›"));
}
