import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { render } = await import("../../crosslayer/gui/static/js/screens/flows.js");
import { runView, ctxFor, flowRow } from "./fixtures.mjs";

const mount = (route, view = runView()) => {
  const { ctx, calls } = ctxFor(view, { screen: "flows", param: null, query: {}, ...route });
  const root = document.createElement("div");
  render(root, ctx);
  return { root, calls };
};
const bodyRows = (root) => root.querySelector("tbody").querySelectorAll("tr");

test("table columns and ip:port cells", () => {
  const { root } = mount({});
  const heads = root.querySelector("thead").querySelectorAll("th").map((th) => th.textContent);
  assert.deepEqual(heads, ["time", "source", "destination", "SNI", "JA4", "verdict", "mismatch", "score"]);
  assert.equal(bodyRows(root).length, 3);
  assert.match(bodyRows(root)[0].textContent, /10\.0\.0\.1:50000/);
  assert.match(bodyRows(root)[0].textContent, /2026-11-06 03:30:00 UTC/);
});
test("chip groups with counts toggle the hash", () => {
  const { root, calls } = mount({});
  const groups = root.querySelectorAll("div").filter((d) => d.getAttribute("role") === "group").map((g) => g.getAttribute("aria-label"));
  assert.deepEqual(groups, ["Verdict", "Mismatch", "Layer", "Failed check", "Decrypted"]);
  const chip = root.querySelectorAll("button").find((b) => b.textContent.startsWith("!! FLAGGED (1)"));
  chip.click();
  assert.deepEqual(calls.go, ["#/flows?verdict=FLAGGED"]);
});
test("filters apply and the count says N of M", () => {
  const { root } = mount({ query: { mismatch: "TLS/HTTP" } });
  assert.equal(bodyRows(root).length, 1);
  assert.match(root.textContent, /1 of 3 flows/);
});
test("search filters the table in place", async () => {
  const { root } = mount({});
  const box = root.querySelector("input");
  box.value = "ONERROR";
  box.dispatch("input");
  await new Promise((r) => setTimeout(r, 250));
  assert.equal(bodyRows(root).length, 1);
  assert.match(root.textContent, /1 of 3 flows/);
});
test("5000 flows paginate at 2000", () => {
  const view = runView();
  view.flows = Array.from({ length: 5000 }, (_, i) => flowRow(`f${i}`));
  const { root } = mount({}, view);
  assert.equal(bodyRows(root).length, 2000);
  assert.match(root.querySelector(".pager").textContent, /page 1 of 3/);
});
test("Export CSV posts exactly the filtered flow ids", async () => {
  let sent = null;
  globalThis.fetch = async (url, opts) => { sent = { url, opts }; return { ok: true, headers: { get: () => null }, blob: async () => "b" }; };
  globalThis.URL.createObjectURL = () => "blob:x"; globalThis.URL.revokeObjectURL = () => {};
  const { root } = mount({ query: { verdict: "FLAGGED" } });
  root.querySelectorAll("button").find((b) => b.textContent.startsWith("Export CSV")).click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(sent.url, "/api/runs/current/csv?kind=flows");
  assert.equal(sent.opts.method, "POST");
  assert.deepEqual(JSON.parse(sent.opts.body), { flow_ids: ["f-bad"] });
  assert.equal(sent.opts.headers["X-Requested-With"], "dashboard");
});
test("detail: bundle key/values, all checks, unjudged flow", () => {
  const view = runView();
  view.flows.push(flowRow("f-un", { verdict: null, score: null, session_id: null, checks: [], bundle: { b: [1, 2], a: "<img src=x>" } }));
  const { root } = mount({ param: "f-un" }, view);
  const d = root.querySelector(".detail");
  assert.match(d.textContent, /not judged \(no session\)/);
  const keys = d.querySelector("dl").querySelectorAll("dt").map((x) => x.textContent);
  assert.deepEqual(keys, ["a", "b"]);
  assert.match(d.textContent, /\[1,2\]/);
  assert.equal(d.querySelectorAll("img").length, 0);
  const d2 = mount({ param: "f-bad" }).root.querySelector(".detail");
  assert.match(d2.textContent, /— sni_destination_matches_dns.*not judged: no DNS in capture/);
});

// ---- M4 deferred minors ----
test("chip links keep a search that was typed but not yet applied", () => {
  const { root, calls } = mount({});
  root.querySelector("input").value = "onerror";          // no input event: still inside the debounce
  root.querySelectorAll("button").find((b) => b.textContent.startsWith("!! FLAGGED (1)")).click();
  assert.deepEqual(calls.go, ["#/flows?verdict=FLAGGED&q=onerror"]);
});

test("a row click keeps the page; the page comes back from the URL", () => {
  const view = runView();
  view.flows = Array.from({ length: 5000 }, (_, i) => flowRow(`f${i}`));
  const { root, calls } = mount({}, view);
  root.querySelector(".pager").querySelectorAll("button").find((b) => /next/i.test(b.textContent)).click();
  bodyRows(root)[0].click();
  assert.deepEqual(calls.go, ["#/flows/f2000?page=2"]);
  const again = mount({ param: "f2000", query: { page: "2" } }, view);
  assert.match(again.root.querySelector(".pager").textContent, /page 2 of 3/);
});
