// Sessions: filterable list (worst first) + detail of one session.
// Display only: everything comes from the RunView; nothing here re-scores.

import { el, fmt, verdictBadge, VERDICT_SYMBOL } from "../dom.js";
import { chipCounts, matchSession, parseFilters } from "../filters.js";
import { checkList, layerGrid } from "../layers.js";
import { subscoreBars } from "../charts.js";
import { activeChips, chipGroup, hrefWith, noRunCard } from "../widgets.js";

const RANK = { FLAGGED: 0, SUSPICIOUS: 1, UNCERTAIN: 2, CONSISTENT: 3 };

export function sortSessions(sessions) {
  return [...sessions].sort((a, b) => (RANK[a.verdict] ?? 9) - (RANK[b.verdict] ?? 9)
    || (b.score || 0) - (a.score || 0) || String(a.session_id).localeCompare(String(b.session_id)));
}

// One plain sentence; the rule reasons follow below it.
function headlineOf(s) {
  const n = s.flow_ids.length;
  const failed = s.failed_checks.length ? `failed: ${s.failed_checks.join(", ")}` : "no check failed";
  return `${s.verdict} — score ${fmt(s.score)} from ${n} flow${n === 1 ? "" : "s"}; ${failed}.`;
}

function detail(s, view, flowsById) {
  const why = view.why_it_matters || {};
  const worst = flowsById[s.worst_flow_id] || flowsById[s.flow_ids[0]];
  const failedFlowChecks = worst ? worst.checks : [];
  return el("section", { class: "card detail" },
    el("div", {}, verdictBadge(s.verdict), " ", el("span", { class: "mono" }, s.session_id),
       el("span", { class: "muted" }, ` · client ${s.src_ip || "—"}`)),
    el("p", { class: "headline" }, headlineOf(s)),
    el("h2", {}, "Layers of the worst flow"),
    worst ? layerGrid(worst, why) : el("p", { class: "muted" }, "— no flow recorded"),
    el("h2", {}, "Sub-scores"),
    subscoreBars(s.subscores, s.score),
    el("h2", {}, "Checks (worst flow)"),
    checkList(failedFlowChecks, why),
    el("h2", {}, "Drift across the session"),
    s.drift_events.length
      ? el("ul", { class: "checks" }, s.drift_events.map((d) =>
          el("li", { class: "fail" }, `!! ${d.field}: ${d.baseline ?? "—"} → ${d.observed ?? "—"} `,
             el("span", { class: "muted" }, `(flow ${d.flow_id})`))))
      : el("p", { class: "muted" }, "— no drift"),
    el("h2", {}, "Session checks"),
    s.session_checks.length ? checkList(s.session_checks, why) : el("p", { class: "muted" }, "— none"),
    el("h2", {}, "Explanation ", el("span", { class: "prose-note" }, `LLM prose, not evidence (source: ${s.explanation_source || "none"})`)),
    el("p", {}, s.explanation || "—"),
    el("h2", {}, `Flows (${s.flow_ids.length})`),
    el("ul", { class: "checks" }, s.flow_ids.map((id) => {
      const f = flowsById[id];
      return el("li", {}, el("a", { href: `#/flows/${encodeURIComponent(id)}` },
        `${f && f.verdict ? VERDICT_SYMBOL[f.verdict] + " " : ""}${f ? (f.sni || f.dst_ip) : id}`),
        el("span", { class: "muted" }, f ? ` ${f.dst_ip}:${f.dst_port ?? ""} · score ${fmt(f.score)}` : ""));
    })));
}

export function render(root, ctx) {
  const view = ctx.view;
  if (!view) { root.append(noRunCard(ctx)); return; }
  const filters = parseFilters(ctx.route.query);
  const flowsById = Object.fromEntries(view.flows.map((f) => [f.flow_id, f]));
  const all = sortSessions(view.sessions || []);
  if (!all.length) {
    root.append(el("section", { class: "card" }, el("p", {}, "No sessions in this run."),
      el("p", { class: "muted" }, "Flows without a TCP or TLS handshake can't be attributed to a client and are not judged.")));
    return;
  }
  const shown = all.filter((s) => matchSession(s, filters, flowsById));
  const selectedId = ctx.route.param || (shown[0] || all[0]).session_id;
  const selected = all.find((s) => s.session_id === selectedId);
  const base = "#/sessions";
  const query = Object.keys(filters).length ? `?${hrefWith("", filters).slice(1)}` : "";
  const counts = chipCounts(all.map((s) => ({ verdict: s.verdict })), "verdict");

  const list = el("div", { class: "list", role: "list" },
    shown.length ? shown.map((s) => el("a", {
      href: `${base}/${encodeURIComponent(s.session_id)}${query}`, "data-id": s.session_id, role: "listitem",
      "aria-current": s.session_id === selectedId ? "true" : null },
      el("div", {}, verdictBadge(s.verdict), " ", `score ${fmt(s.score)}`),
      el("div", { class: "sub" }, `${s.src_ip || "—"} · ${s.flow_ids.length} flow(s)`),
      s.failed_checks.length ? el("div", { class: "sub" }, s.failed_checks.join(", ")) : null))
    : el("p", { class: "muted" }, "No sessions match these filters."));

  root.append(...[
    el("h1", { class: "headline" }, `Sessions (${shown.length} of ${all.length})`),
    chipGroup("Verdict", "verdict", counts, filters, base, ctx.go, (v) => `${VERDICT_SYMBOL[v]} ${v}`),
    activeChips(filters, base, ctx.go),
    el("div", { class: "split" }, list,
      selected ? detail(selected, view, flowsById)
        : el("section", { class: "card detail" }, el("p", {}, `No session ${selectedId} in this run.`))),
  ].filter(Boolean));   // a missing chip row is null, and append(null) would print "null"
}
