// Hand-drawn SVG charts. Pure: data in, SVG element out. Colours are CSS
// variables only, so every theme recolours them. Bars are keyboard links
// (role=link, tabindex=0, Enter/click -> location.hash).

import { fmtTime, svg, VERDICT_SYMBOL, VERDICT_TONE, VERDICTS } from "./dom.js";

const FONT = 14;
const SMALL = 12;
const tone = (t) => `var(--${t || "mag"})`;
const finite = (n, fallback = 0) => (Number.isFinite(n) ? n : fallback);

function frame(width, height, label) {
  return svg("svg", { viewBox: `0 0 ${width} ${height}`, width: "100%", role: "img",
                      "aria-label": label || "chart", class: "chart" });
}

function noData(width, label) {
  const root = frame(width, 60, label);
  root.append(svg("text", { x: width / 2, y: 34, "text-anchor": "middle", fill: "var(--muted)",
                            "font-size": FONT }, "No data"));
  return root;
}

function linkify(node, hash) {
  if (!hash) return node;
  node.setAttribute("role", "link");
  node.setAttribute("tabindex", "0");
  node.setAttribute("class", ((node.getAttribute("class") || "") + " link").trim());
  const go = () => { location.hash = hash; };
  node.addEventListener("click", go);
  node.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
  return node;
}

// Horizontal bars. rows = [{label, value, tone?}].
export function barChart(rows, { width = 460, label, href, labelW = 120 } = {}) {
  if (!rows || rows.length === 0) return noData(width, label);
  const rowH = 30, valueW = 40, top = 6;
  const height = top * 2 + rows.length * rowH;
  const max = Math.max(...rows.map((r) => finite(r.value)), 0);
  const span = width - labelW - valueW;
  const root = frame(width, height, label);
  rows.forEach((row, i) => {
    const value = finite(row.value);
    const y = top + i * rowH;
    const w = max > 0 ? (value / max) * span : 0;
    const g = svg("g", {},
      svg("title", {}, `${row.label}: ${value}`),
      svg("text", { x: labelW - 8, y: y + rowH / 2 + 4, "text-anchor": "end", fill: "var(--text)", "font-size": FONT }, row.label),
      svg("rect", { x: labelW, y: y + 4, width: w.toFixed(2), height: rowH - 8, rx: 2, fill: tone(row.tone) }),
      svg("text", { x: labelW + w + 6, y: y + rowH / 2 + 4, fill: "var(--muted)", "font-size": FONT }, String(value)));
    root.append(href ? linkify(g, href(row)) : g);
  });
  return root;
}

// Vertical bars, one per session (highest score first), dashed FLAGGED threshold.
export function sessionScores(sessions, { threshold = 40, width = 460, max = 40 } = {}) {
  const label = "Score per session";
  if (!sessions || sessions.length === 0) return noData(width, label);
  const sorted = [...sessions].sort((a, b) => finite(b.score) - finite(a.score));
  const shown = sorted.slice(0, max);
  const height = 250, left = 30, bottom = 54, top = 14;
  const plotH = height - top - bottom;
  const peak = Math.max(finite(threshold), ...shown.map((s) => finite(s.score)), 1);
  const slot = (width - left - 8) / shown.length;
  const y = (v) => top + plotH - (finite(v) / peak) * plotH;
  const root = frame(width, height, label);
  root.append(svg("line", { x1: left, x2: width - 4, y1: top + plotH, y2: top + plotH, stroke: "var(--line)" }));
  shown.forEach((s, i) => {
    // A score of 0 still gets a 2-unit stub, so every session stays visible and clickable.
    const h = Math.max((finite(s.score) / peak) * plotH, 2);
    const verdictTone = VERDICT_TONE[s.verdict] || "unk";
    const g = svg("g", {},
      svg("title", {}, `${s.session_id}: ${VERDICT_SYMBOL[s.verdict] || ""} ${s.verdict} · score ${finite(s.score)}`),
      svg("rect", { class: "bar", x: (left + i * slot + slot * 0.15).toFixed(2), y: (top + plotH - h).toFixed(2),
                    width: Math.max(slot * 0.7, 1).toFixed(2), height: h.toFixed(2), fill: tone(verdictTone) }));
    root.append(linkify(g, `#/sessions/${encodeURIComponent(s.session_id)}`));
  });
  const ty = y(threshold).toFixed(2);
  root.append(
    svg("line", { class: "threshold", x1: left, x2: width - 4, y1: ty, y2: ty, stroke: "var(--bad)", "stroke-dasharray": "5 4" }),
    svg("text", { x: 2, y: Number(ty) + 4, fill: "var(--bad-text)", "font-size": SMALL }, String(finite(threshold))));
  const legend = svg("g", {});
  ["CONSISTENT", "SUSPICIOUS", "FLAGGED", "UNCERTAIN"].forEach((v, i) => {
    const x = 4 + (i % 2) * 210;
    const ly = height - (i < 2 ? 34 : 14);
    legend.append(linkify(svg("g", { class: "legend-item" },
      svg("rect", { x, y: ly - 10, width: 11, height: 11, fill: tone(VERDICT_TONE[v]) }),
      svg("text", { x: x + 16, y: ly, fill: "var(--muted)", "font-size": SMALL }, `${VERDICT_SYMBOL[v]} ${v}`)),
      `#/sessions?verdict=${v}`));
  });
  root.append(legend);
  if (sorted.length > shown.length) {
    root.append(svg("text", { x: width - 4, y: top + 8, "text-anchor": "end", fill: "var(--muted)", "font-size": SMALL },
                    `showing ${shown.length} of ${sorted.length}`));
  }
  return root;
}

// Flows over time: one mark per flow; alerting flows are larger and labelled !!.
export function flowTimeline(flows, { width = 460 } = {}) {
  const label = "Flows over time";
  if (!flows || flows.length === 0) return noData(width, label);
  const times = flows.map((f) => finite(Date.parse(f.captured_at), 0));
  let t0 = Infinity, t1 = -Infinity;          // a loop, not Math.min(...times): spread overflows the stack at ~125k
  for (const t of times) { if (t < t0) t0 = t; if (t > t1) t1 = t; }
  const height = 96, left = 14, right = 14, mid = 46;
  const x = (t) => (t1 > t0 ? left + ((t - t0) / (t1 - t0)) * (width - left - right) : width / 2);
  const root = frame(width, height, label);
  root.append(svg("line", { x1: left, x2: width - right, y1: mid, y2: mid, stroke: "var(--line)" }));
  flows.forEach((f, i) => {
    const cx = x(times[i]).toFixed(2);
    const alert = f.verdict === "FLAGGED" || f.verdict === "SUSPICIOUS";
    const t = f.verdict === null || f.verdict === undefined ? "unk" : VERDICT_TONE[f.verdict] || "unk";
    const mark = svg("g", {},
      svg("title", {}, `${f.captured_at} · ${f.verdict || "not judged"}`),
      svg("circle", { cx, cy: mid, r: alert ? 6 : 3.5,
                      fill: f.verdict ? tone(t) : "none", stroke: tone(t), "stroke-width": 1.5 }));
    if (alert) mark.append(svg("text", { x: cx, y: mid - 10, "text-anchor": "middle", fill: "var(--bad-text)",
                                         "font-size": SMALL }, VERDICT_SYMBOL[f.verdict]));
    root.append(f.flow_id ? linkify(mark, `#/flows/${encodeURIComponent(f.flow_id)}`) : mark);
  });
  const fmtTime = (t) => new Date(t).toISOString().slice(11, 19);
  root.append(
    svg("text", { x: left, y: height - 8, fill: "var(--muted)", "font-size": SMALL }, fmtTime(t0)),
    svg("text", { x: width - right, y: height - 8, "text-anchor": "end", fill: "var(--muted)", "font-size": SMALL }, fmtTime(t1)));
  return root;
}

// Sub-score bars (spec 4.1): one bar per group, points + coverage; they sum
// to the session score. null = a run stored before the parts were recorded.
export const SUBSCORE_GROUPS = ["TLS", "TCP", "HTTP", "Certificate", "DNS", "Behavior"];
export function subscoreBars(subscores, score, { width = 460 } = {}) {
  const label = "Sub-scores";
  if (!subscores) {
    const root = frame(width, 40, label);
    root.append(svg("text", { x: 4, y: 24, fill: "var(--muted)", "font-size": SMALL },
                    "sub-scores unavailable (stored before this field existed)"));
    return root;
  }
  const rowH = 26, labelW = 92, noteW = 150, top = 4;
  const height = top * 2 + (SUBSCORE_GROUPS.length + 1) * rowH;
  const peak = Math.max(finite(score), ...SUBSCORE_GROUPS.map((g) => finite((subscores[g] || {}).points)), 1);
  const span = width - labelW - noteW;
  const root = frame(width, height, label);
  SUBSCORE_GROUPS.forEach((g, i) => {
    const s = subscores[g] || { points: 0, applicable: 0, passed: 0 };
    const y = top + i * rowH, pts = finite(s.points), w = (pts / peak) * span;
    const note = s.applicable ? `${fmtPts(pts)} · ${s.passed}/${s.applicable} passed` : `${fmtPts(pts)} · not visible`;
    root.append(svg("g", {},
      svg("text", { x: labelW - 8, y: y + rowH / 2 + 4, "text-anchor": "end", fill: "var(--text)", "font-size": FONT }, g),
      svg("rect", { x: labelW, y: y + 5, width: w.toFixed(2), height: rowH - 10, rx: 2, fill: pts > 0 ? tone("bad") : tone("line") }),
      svg("text", { x: labelW + w + 6, y: y + rowH / 2 + 4, fill: "var(--muted)", "font-size": SMALL }, note)));
  });
  root.append(svg("text", { x: labelW, y: top + SUBSCORE_GROUPS.length * rowH + rowH / 2 + 4, fill: "var(--text)",
                            "font-size": FONT }, `= ${fmtPts(finite(score))} (session score)`));
  return root;
}
const fmtPts = (n) => (Number.isInteger(n) ? String(n) : n.toFixed(2));

// 2x2 confusion matrix; every cell carries its own text label (never colour only).
export function confusionMatrix({ tp = 0, fp = 0, tn = 0, fn = 0 } = {}, { width = 300 } = {}) {
  const root = frame(width, 170, "Confusion matrix");
  const cell = 100, left = 90, top = 30;
  root.append(
    svg("text", { x: left + cell, y: 16, "text-anchor": "middle", fill: "var(--muted)", "font-size": SMALL }, "predicted alert · no alert"),
    svg("text", { x: 4, y: top + cell * 0.3 + 2, fill: "var(--muted)", "font-size": SMALL }, "actual spoof"),
    svg("text", { x: 4, y: top + cell * 0.6 + cell * 0.3 + 2, fill: "var(--muted)", "font-size": SMALL }, "actual benign"));
  const cells = [["TP", tp, "ok", 0, 0], ["FN", fn, "bad", 1, 0], ["FP", fp, "bad", 0, 1], ["TN", tn, "ok", 1, 1]];
  for (const [name, n, t, cx, cy] of cells) {
    const x = left + cx * cell, y = top + cy * cell * 0.6;
    const wrong = (name === "FN" || name === "FP") && finite(n) > 0;
    root.append(svg("g", {},
      svg("rect", { x, y, width: cell - 4, height: cell * 0.6 - 4, rx: 3, fill: wrong ? "var(--fail-bg)" : "var(--panel)", stroke: tone("line") }),
      svg("text", { x: x + (cell - 4) / 2, y: y + cell * 0.3 + 2, "text-anchor": "middle", fill: wrong ? "var(--fail-fg)" : "var(--text)",
                    "font-size": FONT }, `${name} ${finite(n)}`)));
  }
  return root;
}

// Accuracy / precision / recall / F1 on a fixed 0-1 scale; null -> "—".
export function metricBars(metrics, { width = 460 } = {}) {
  const names = ["accuracy", "precision", "recall", "f1"];
  const rowH = 28, labelW = 90, valueW = 50, top = 4;
  const root = frame(width, top * 2 + names.length * rowH, "Evaluation metrics");
  const span = width - labelW - valueW;
  names.forEach((name, i) => {
    const v = metrics ? metrics[name] : null;
    const y = top + i * rowH;
    const has = typeof v === "number" && Number.isFinite(v);
    const w = has ? Math.max(0, Math.min(1, v)) * span : 0;
    root.append(svg("g", {},
      svg("text", { x: labelW - 8, y: y + rowH / 2 + 4, "text-anchor": "end", fill: "var(--text)", "font-size": FONT }, name),
      svg("rect", { x: labelW, y: y + 5, width: span, height: rowH - 10, rx: 2, fill: "none", stroke: tone("line") }),
      svg("rect", { x: labelW, y: y + 5, width: w.toFixed(2), height: rowH - 10, rx: 2, fill: tone("mag") }),
      svg("text", { x: labelW + span + 6, y: y + rowH / 2 + 4, fill: "var(--muted)", "font-size": FONT }, has ? v.toFixed(2) : "—")));
  });
  return root;
}

// One stacked bar per stored run (oldest first), verdict tones + symbols in the legend.
export function runVerdictBars(runs, { width = 460 } = {}) {
  const label = "Session verdicts across runs";
  if (!runs || runs.length === 0) return noData(width, label);
  const height = 220, left = 30, bottom = 54, top = 10;
  const plotH = height - top - bottom;
  const totals = runs.map((r) => VERDICTS.reduce((a, v) => a + finite((r.verdict_counts || {})[v]), 0));
  let peak = 1;
  for (const n of totals) if (n > peak) peak = n;
  const slot = (width - left - 8) / runs.length;
  const root = frame(width, height, label);
  root.append(svg("line", { x1: left, x2: width - 4, y1: top + plotH, y2: top + plotH, stroke: "var(--line)" }));
  runs.forEach((r, i) => {
    let y = top + plotH;
    const g = svg("g", {}, svg("title", {}, `${r.source || "unknown source"} · ${fmtTime(r.created_at)} · ` +
      VERDICTS.map((v) => `${VERDICT_SYMBOL[v]} ${finite((r.verdict_counts || {})[v])}`).join(" ")));
    for (const v of VERDICTS) {
      const h = (finite((r.verdict_counts || {})[v]) / peak) * plotH;
      if (h <= 0) continue;
      y -= h;
      g.append(svg("rect", { x: (left + i * slot + slot * 0.15).toFixed(2), y: y.toFixed(2),
                             width: Math.max(slot * 0.7, 1).toFixed(2), height: h.toFixed(2), fill: tone(VERDICT_TONE[v]) }));
    }
    root.append(g);
  });
  root.append(svg("text", { x: 2, y: top + 10, fill: "var(--muted)", "font-size": SMALL }, String(peak)));
  VERDICTS.forEach((v, i) => {
    const x = 4 + (i % 2) * 210, ly = height - (i < 2 ? 34 : 14);
    root.append(svg("rect", { x, y: ly - 10, width: 11, height: 11, fill: tone(VERDICT_TONE[v]) }),
                svg("text", { x: x + 16, y: ly, fill: "var(--muted)", "font-size": SMALL }, `${VERDICT_SYMBOL[v]} ${v}`));
  });
  return root;
}
