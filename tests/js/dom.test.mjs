import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { el, svg, clear, verdictBadge, fmt, VERDICTS, VERDICT_SYMBOL } = await import("../../changeling/gui/static/js/dom.js");

test("el puts attacker text in a text node", () => {
  const n = el("p", {}, "<img src=x onerror=alert(1)>");
  assert.equal(n.childNodes[0].nodeType, 3);
  assert.equal(n.querySelectorAll("img").length, 0);
  assert.equal(n.textContent, "<img src=x onerror=alert(1)>");
});
test("el sets attributes and listeners, skips null attrs", () => {
  let clicked = 0;
  const n = el("button", { class: "a b", "data-x": "1", "aria-label": "go", title: null, on: { click: () => clicked++ } }, "Go");
  assert.equal(n.getAttribute("class"), "a b"); assert.equal(n.getAttribute("data-x"), "1");
  assert.equal(n.getAttribute("title"), null); n.click(); assert.equal(clicked, 1);
});
test("el accepts numbers, nested arrays and skips null children", () => {
  const n = el("div", {}, 3, null, [el("i"), "x"], false);
  assert.equal(n.textContent, "3x"); assert.equal(n.querySelectorAll("i").length, 1);
});
test("svg uses the SVG namespace", () => assert.equal(svg("rect").namespaceURI, "http://www.w3.org/2000/svg"));
test("clear empties a node", () => { const n = el("div", {}, "a", el("b")); clear(n); assert.equal(n.childNodes.length, 0); });
test("verdictBadge carries a symbol", () => {
  assert.equal(verdictBadge("FLAGGED").textContent, "!! FLAGGED");
  assert.equal(verdictBadge("CONSISTENT").textContent, "[ok] CONSISTENT");
  assert.ok(verdictBadge("UNCERTAIN").classList.contains("v-UNCERTAIN"));
  assert.deepEqual(VERDICTS, ["CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED"]);
  assert.equal(VERDICT_SYMBOL.SUSPICIOUS, "!"); assert.equal(VERDICT_SYMBOL.UNCERTAIN, "—");
});
test("fmt shows a dash for missing", () => {
  assert.equal(fmt(null), "—"); assert.equal(fmt(undefined), "—");
  assert.equal(fmt(2.345), "2.3"); assert.equal(fmt(40), "40"); assert.equal(fmt(0), "0");
});

test("fmtTime renders UTC explicitly", async () => {
  const { fmtTime } = await import("../../changeling/gui/static/js/dom.js");
  assert.equal(fmtTime("2026-11-06T03:30:00+00:00"), "2026-11-06 03:30:00 UTC");
  assert.equal(fmtTime("2026-11-06T08:30:00+05:00"), "2026-11-06 03:30:00 UTC");
  assert.equal(fmtTime(null), "—");
  assert.equal(fmtTime("garbage"), "—");
});
