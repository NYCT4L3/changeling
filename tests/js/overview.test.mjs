import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { render } = await import("../../crosslayer/gui/static/js/screens/overview.js");
import { runView, ctxFor } from "./fixtures.mjs";

test("flows judged tile counts only CONSISTENT/SUSPICIOUS/FLAGGED flows", () => {
  const view = runView();
  view.statistics = { flow_verdicts: { CONSISTENT: 3, UNCERTAIN: 5, SUSPICIOUS: 1, FLAGGED: 2 }, session_verdicts: {} };
  const root = document.createElement("div");
  render(root, ctxFor(view, { screen: "overview", query: {} }).ctx);
  const tile = root.querySelectorAll("a").find((a) => a.textContent.includes("flows judged"));
  assert.match(tile.textContent, /^6flows judged/);
});

function renderStats(statistics) {
  const view = runView();
  view.statistics = statistics;
  const root = document.createElement("div");
  render(root, ctxFor(view, { screen: "overview", query: {} }).ctx);
  return root;
}

test("alert tiles are neutral at zero and toned above zero", () => {
  const root = renderStats({ flow_verdicts: {}, session_verdicts: { CONSISTENT: 1, UNCERTAIN: 0, SUSPICIOUS: 2, FLAGGED: 0 } });
  const tiles = root.querySelectorAll("a").filter((a) => a.className.split(" ").includes("tile"));
  const byLabel = (v) => tiles.find((a) => a.textContent.includes(`${v} sessions`));
  assert.ok(!/\bt-/.test(byLabel("FLAGGED").className));
  assert.ok(/\bt-/.test(byLabel("SUSPICIOUS").className));
  assert.ok(!/\bt-/.test(byLabel("UNCERTAIN").className));
});

const statRow = (root, key) => {
  const dts = root.querySelectorAll("dt");
  const i = dts.findIndex((d) => d.textContent === key);
  return root.querySelectorAll("dd")[i].textContent;
};

test("flows not attributed shows the reason", () => {
  assert.equal(statRow(renderStats({ session_verdicts: {}, unattributed_flows: 1, unattributed_reasons: { not_tls: 1 } }),
    "Flows not attributed"), "1 (no TLS or QUIC)");
  assert.equal(statRow(renderStats({ session_verdicts: {}, unattributed_flows: 2, unattributed_reasons: { midstream: 2 } }),
    "Flows not attributed"), "2 (mid-connection)");
  assert.equal(statRow(renderStats({ session_verdicts: {}, unattributed_flows: 3,
    unattributed_reasons: { not_tls: 1, midstream: 2 } }), "Flows not attributed"), "3 (1 no TLS or QUIC, 2 mid-connection)");
});
