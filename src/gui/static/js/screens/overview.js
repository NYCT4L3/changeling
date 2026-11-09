import { el, fmt, VERDICT_SYMBOL, VERDICT_TONE } from "../dom.js";
import { barChart, flowTimeline, sessionScores } from "../charts.js";
import { headline, metaLine } from "../headline.js";

function tile(href, n, label, tone) {
  return el("a", { class: `tile${tone ? " t-" + tone : ""}`, href }, el("div", { class: "n" }, String(n)),
            el("div", { class: "k" }, label));
}

// "Flows not attributed" with the reason(s) from statistics.unattributed_reasons.
function unattributedText(stats) {
  const n = stats.unattributed_flows, r = stats.unattributed_reasons || {};
  if (!n) return fmt(n);
  if (r.not_tls && r.midstream) return `${n} (${r.not_tls} no TLS or QUIC, ${r.midstream} mid-connection)`;
  if (r.not_tls) return `${n} (no TLS or QUIC)`;
  if (r.midstream) return `${n} (mid-connection)`;
  return fmt(n);
}

function statsPanel(stats) {
  const s = stats.score || {}, d = stats.decryption || {}, f = stats.fingerprints || {};
  const applicable = Object.entries(stats.applicable_checks || {}).map(([n, c]) => `${n} checks: ${c}`).join(", ");
  const rows = [
    ["Score mean / median / max", `${fmt(s.mean)} / ${fmt(s.median)} / ${fmt(s.max)}`],
    ["Alert rate", stats.alert_rate === null || stats.alert_rate === undefined ? "—"
      : `${(stats.alert_rate * 100).toFixed(1)}% (no labels; not a detection rate)`],
    ["Decrypted", d.tls_flows ? `${d.decrypted}/${d.tls_flows} TLS flows (${fmt(d.percent)}%)` : "no TLS flows"],
    ["Applicable checks per flow", applicable || "—"],
    ["Flows not attributed", unattributedText(stats)],
    ["Distinct JA4 / JA4Q / JA4T / JA4H2", `${fmt(f.distinct_ja4)} / ${fmt(f.distinct_ja4q)} / ${fmt(f.distinct_ja4t)} / ${fmt(f.distinct_ja4h2)}`],
    ["Seen in earlier runs", f.seen_before === null || f.seen_before === undefined ? "— (run not stored)" : `${f.seen_before} JA4`],
  ];
  const dl = el("dl", { class: "stats" });
  for (const [k, v] of rows) dl.append(el("dt", {}, k), el("dd", {}, v));
  const top = f.top_client_hellos || [];
  dl.append(el("dt", {}, "Top client hellos"),
            el("dd", {}, top.length ? top.map(([value, n]) => el("div", {}, `${value} ×${n}`)) : "—"));
  return el("section", { class: "card wide" }, el("h2", {}, "Statistics"), dl);
}

export function render(root, ctx) {
  const view = ctx.view;
  if (!view) {
    root.append(el("section", { class: "card" }, el("p", { class: "headline" }, "No run yet."),
      el("button", { type: "button", class: "primary", on: { click: () => ctx.go("#/run") } }, "Start a run")));
    return;
  }
  const stats = view.statistics || {};
  const sv = stats.session_verdicts || {};
  const fv = stats.flow_verdicts || {};
  const judgedFlows = (fv.CONSISTENT || 0) + (fv.SUSPICIOUS || 0) + (fv.FLAGGED || 0);   // UNCERTAIN = not judged
  const mismatch = Object.entries(stats.mismatch_distribution || {})
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([label, value]) => ({ label, value }));
  const threshold = (view.scoring && view.scoring.flagged_min_score) ?? 40;

  root.append(
    el("h1", { class: "headline" }, headline(stats)),
    el("p", { class: "meta" }, metaLine(view)),
    el("div", { class: "tiles" },
      tile("#/flows", judgedFlows, "flows judged"),
      ...["CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED"].map((v) =>
        tile(`#/sessions?verdict=${v}`, sv[v] || 0, `${VERDICT_SYMBOL[v]} ${v} sessions`,
          (sv[v] || 0) > 0 ? VERDICT_TONE[v] : null))),   // neutral at 0: an empty alert tile isn't an alert
    el("div", { class: "grid two" },
      el("section", { class: "card" }, el("h2", {}, "Layer-pair mismatches (flows)"),
        barChart(mismatch, { label: "Layer-pair mismatches", href: (r) => `#/flows?mismatch=${encodeURIComponent(r.label)}` })),
      el("section", { class: "card" }, el("h2", {}, `Score per session (FLAGGED at ${threshold})`),
        sessionScores(view.sessions || [], { threshold })),
      el("section", { class: "card" }, el("h2", {}, "Flows over time"), flowTimeline(view.flows || [])),
      statsPanel(stats)));
}
