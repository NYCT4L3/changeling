import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { render, sortSessions } = await import("../../crosslayer/gui/static/js/screens/sessions.js");
import { runView, ctxFor } from "./fixtures.mjs";

const mount = (route) => {
  const view = runView();
  const { ctx, calls } = ctxFor(view, { screen: "sessions", param: null, query: {}, ...route });
  const root = document.createElement("div");
  render(root, ctx);
  return { root, calls };
};
const listIds = (root) => root.querySelector(".list").querySelectorAll("a").map((a) => a.getAttribute("data-id"));

test("worst first", () => {
  assert.deepEqual(sortSessions(runView().sessions).map((s) => s.session_id), ["s-flag", "s-sus", "s-ok"]);
  assert.deepEqual(listIds(mount({}).root), ["s-flag", "s-sus", "s-ok"]);
});
test("verdict filter shows a removable chip", () => {
  const { root, calls } = mount({ query: { verdict: "FLAGGED" } });
  assert.deepEqual(listIds(root), ["s-flag"]);
  const chip = root.querySelectorAll("button").find((b) => b.textContent.includes("verdict: FLAGGED"));
  chip.click();
  assert.deepEqual(calls.go, ["#/sessions"]);
});
test("detail of the selected session", () => {
  const { root } = mount({ param: "s-flag" });
  const d = root.querySelector(".detail");
  const text = d.textContent;
  assert.match(text, /!! FLAGGED/);
  assert.match(text, /score 40/);
  assert.equal(d.querySelectorAll("table").filter((t) => t.getAttribute("class") === "layer-grid").length, 1);
  assert.match(text, /= 40 \(session score\)/);
  assert.match(text, /!! sni_matches_host_header/);
  assert.match(text, /The SNI and Host must agree\./);
  assert.match(text, /ja4h2: A → B/);
  assert.match(text, /certificates_not_minted_on_the_fly.*not judged: fewer than 3 leaves/);
  assert.match(text, /LLM prose, not evidence \(source: ollama\)/);
  assert.match(text, /The SNI said one thing\./);
  assert.match(text, /<img src=x onerror=alert\(1\)>/);
  assert.equal(d.querySelectorAll("img").length, 0);
  const flowLinks = d.querySelectorAll("a").map((a) => a.getAttribute("href"));
  assert.ok(flowLinks.includes("#/flows/f-bad"));
});
test("no selection picks the first; unknown id says so", () => {
  assert.match(mount({}).root.querySelector(".detail").textContent, /s-flag/);
  assert.match(mount({ param: "nope" }).root.querySelector(".detail").textContent, /No session nope in this run/);
});
test("no run and no sessions", () => {
  const root = document.createElement("div");
  render(root, ctxFor(null, { screen: "sessions", query: {} }).ctx);
  assert.match(root.textContent, /No run yet/);
  const view = runView(); view.sessions = [];
  const r2 = document.createElement("div");
  render(r2, ctxFor(view, { screen: "sessions", query: {} }).ctx);
  assert.match(r2.textContent, /No sessions in this run\./);
});
test("filter matching nothing", () => {
  assert.match(mount({ query: { verdict: "UNCERTAIN" } }).root.textContent, /No sessions match these filters/);
});
