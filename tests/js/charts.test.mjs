import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, allAttributes } from "./dom_shim.mjs";
installDom();
const { barChart, sessionScores, flowTimeline } = await import("../../crosslayer/gui/static/js/charts.js");

const noBadNumbers = (root) => {
  for (const [tag, k, v] of allAttributes(root)) assert.ok(!/NaN|Infinity|undefined/.test(v), `${tag}.${k}=${v}`);
};
const colorsAreVars = (root) => {
  for (const [tag, k, v] of allAttributes(root))
    if (k === "fill" || k === "stroke") assert.ok(v.startsWith("var(--") || v === "none", `${tag}.${k}=${v}`);
};

test("barChart: one link per row, widths proportional, title text", () => {
  const c = barChart([{ label: "TLS/HTTP", value: 10 }, { label: "TCP-only", value: 20, tone: "bad" }],
                     { label: "Mismatches", href: r => "#/flows?mismatch=" + r.label });
  const links = c.querySelectorAll("g").filter(g => g.getAttribute("role") === "link");
  assert.equal(links.length, 2);
  const bars = links.map(g => Number(g.querySelector("rect").getAttribute("width")));
  assert.ok(Math.abs(bars[1] / bars[0] - 2) < 0.01, String(bars));
  assert.equal(links[0].querySelector("title").textContent, "TLS/HTTP: 10");
  assert.equal(links[1].getAttribute("tabindex"), "0");
  assert.equal(c.getAttribute("aria-label"), "Mismatches");
  noBadNumbers(c); colorsAreVars(c);
});
test("barChart click and Enter set the hash", () => {
  const c = barChart([{ label: "TLS/HTTP", value: 3 }], { href: r => "#/flows?mismatch=" + r.label });
  const link = c.querySelectorAll("g").find(g => g.getAttribute("role") === "link");
  link.click(); assert.equal(location.hash, "#/flows?mismatch=TLS/HTTP");
  location.hash = ""; link.dispatch("keydown", { key: "Enter" }); assert.equal(location.hash, "#/flows?mismatch=TLS/HTTP");
});
test("barChart with all-zero values has no NaN", () => noBadNumbers(barChart([{ label: "a", value: 0 }])));
test("charts say No data on empty input", () => {
  for (const c of [barChart([]), sessionScores([], { threshold: 40 }), flowTimeline([])]) {
    assert.ok(c.textContent.includes("No data")); noBadNumbers(c);
  }
});
test("sessionScores caps at 40, sorts desc and draws the threshold", () => {
  const sessions = Array.from({ length: 500 }, (_, i) => ({ session_id: "s" + i, score: i % 97, verdict: i % 2 ? "FLAGGED" : "CONSISTENT" }));
  const c = sessionScores(sessions, { threshold: 40 });
  const bars = c.querySelectorAll("rect").filter(r => r.classList.contains("bar"));
  assert.equal(bars.length, 40);
  assert.ok(c.textContent.includes("showing 40 of 500"));
  assert.equal(c.querySelectorAll("line").filter(l => l.classList.contains("threshold")).length, 1);
  assert.ok(c.textContent.includes("!!") && c.textContent.includes("[ok]"));   // legend symbols
  const heights = bars.map(b => Number(b.getAttribute("height")));
  assert.deepEqual(heights, [...heights].sort((a, b) => b - a));
  noBadNumbers(c); colorsAreVars(c);
});
test("sessionScores with all-zero scores and threshold 40 has no NaN", () => {
  noBadNumbers(sessionScores([{ session_id: "a", score: 0, verdict: "CONSISTENT" }], { threshold: 40 }));
});
test("flowTimeline handles one timestamp without NaN", () => {
  const t = "2026-01-01T00:00:00+00:00";
  const c = flowTimeline([{ flow_id: "a", captured_at: t, verdict: "FLAGGED" }, { flow_id: "b", captured_at: t, verdict: null },
                          { flow_id: "c", captured_at: t, verdict: "CONSISTENT" }]);
  noBadNumbers(c); colorsAreVars(c);
  assert.ok(c.textContent.includes("!!"));
});
test("flowTimeline spreads flows over time", () => {
  const c = flowTimeline([{ flow_id: "a", captured_at: "2026-01-01T00:00:00+00:00", verdict: "CONSISTENT" },
                          { flow_id: "b", captured_at: "2026-01-01T00:01:00+00:00", verdict: "SUSPICIOUS" }]);
  const xs = c.querySelectorAll("circle").map(n => Number(n.getAttribute("cx")));
  assert.equal(new Set(xs).size, 2); noBadNumbers(c);
});

const more = await import("../../crosslayer/gui/static/js/charts.js");
test("subscoreBars: null -> stored-before note; groups with coverage", () => {
  assert.match(more.subscoreBars(null, 40).textContent, /sub-scores unavailable \(stored before this field existed\)/);
  const s = { TLS: { points: 20, applicable: 4, passed: 3 }, TCP: { points: 0, applicable: 0, passed: 0 },
              HTTP: { points: 20, applicable: 2, passed: 1 }, Certificate: { points: 0, applicable: 1, passed: 1 },
              DNS: { points: 0, applicable: 0, passed: 0 }, Behavior: { points: 0, applicable: 0, passed: 0 } };
  const c = more.subscoreBars(s, 40);
  noBadNumbers(c); colorsAreVars(c);
  assert.match(c.textContent, /TLS/); assert.match(c.textContent, /3\/4 passed/);
  assert.match(c.textContent, /TCP.*not visible/); assert.match(c.textContent, /= 40/);
});
test("confusionMatrix: 4 labelled cells", () => {
  const c = more.confusionMatrix({ tp: 4, fp: 0, tn: 4, fn: 1 });
  noBadNumbers(c);
  for (const label of ["TP 4", "FP 0", "TN 4", "FN 1"]) assert.ok(c.textContent.includes(label), label);
});
test("metricBars: null -> —, scale 0-1", () => {
  const c = more.metricBars({ accuracy: 1, precision: null, recall: 0.5, f1: 0.667 });
  noBadNumbers(c); colorsAreVars(c);
  assert.match(c.textContent, /precision.*—/); assert.match(c.textContent, /recall.*0\.50/);
});
test("runVerdictBars: one stacked bar per run, legend with symbols", () => {
  const c = more.runVerdictBars([{ run_id: "a", created_at: "2026-11-06T00:00:00+00:00", source: "x.pcap",
                                   verdict_counts: { CONSISTENT: 3, FLAGGED: 1 } },
                                 { run_id: "b", created_at: null, source: null, verdict_counts: {} }]);
  noBadNumbers(c); colorsAreVars(c);
  assert.match(c.textContent, /!! FLAGGED/);
  assert.equal(more.runVerdictBars([]).textContent, "No data");
});
test("flowTimeline handles 200k flows", () => {
  const flows = Array.from({ length: 200000 }, (_, i) => ({ captured_at: new Date(1e12 + i * 1000).toISOString(), verdict: "CONSISTENT" }));
  const c = more.flowTimeline(flows);
  assert.equal(c.localName, "svg");
});

// ---- M4: every chart mark is a filter link (spec 6) ----
test("every timeline mark links to its flow", async () => {
  const { flowTimeline } = await import("../../crosslayer/gui/static/js/charts.js");
  const root = flowTimeline([{ flow_id: "a b", captured_at: "2026-11-06T03:30:00Z", verdict: "FLAGGED" },
                             { flow_id: "c", captured_at: "2026-11-06T03:31:00Z", verdict: null }]);
  const links = root.querySelectorAll("g").filter((g) => g.getAttribute("role") === "link");
  assert.equal(links.length, 2);
  links[0].click();
  assert.equal(globalThis.location.hash, "#/flows/a%20b");
});

test("session-score legend entries filter Sessions by verdict", async () => {
  const { sessionScores } = await import("../../crosslayer/gui/static/js/charts.js");
  const root = sessionScores([{ session_id: "s1", verdict: "FLAGGED", score: 40 }]);
  const legend = root.querySelectorAll(".legend-item");
  assert.equal(legend.length, 4);
  assert.ok(legend.every((g) => g.getAttribute("role") === "link"));
  legend.find((g) => /SUSPICIOUS/.test(g.textContent)).click();
  assert.equal(globalThis.location.hash, "#/sessions?verdict=SUSPICIOUS");
});
