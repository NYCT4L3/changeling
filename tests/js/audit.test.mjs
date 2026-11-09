import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { render, matchRecord } = await import("../../changeling/gui/static/js/screens/audit.js");
import { ctxFor } from "./fixtures.mjs";

const REC = (o) => ({ line: 1, logged_at: "2026-11-06T03:30:00+00:00", kind: "session", id: "s1", verdict: "FLAGGED", score: 40,
                      failed_checks: ["sni_matches_host_header"], hash: "abcdef0123456789ffff", prev_hash: "0", ...o });
const LOGS = { logs: [{ name: "audit.jsonl", records: 3, bytes: 10, modified: "2026-11-06T03:30:00+00:00" },
                      { name: "other.jsonl", records: 1, bytes: 5, modified: "2026-11-06T03:30:00+00:00" }] };
const RECORDS = { records: [REC({}), REC({ line: 3, kind: "flow", id: "<img src=x onerror=alert(1)>", verdict: "CONSISTENT",
                                     failed_checks: [], hash: "9999" })], bad_lines: [2] };

function stub(routes) {
  const calls = [];
  globalThis.fetch = async (url, opts = {}) => {
    calls.push([opts.method || "GET", url]);
    const key = Object.keys(routes).find((k) => url.startsWith(k));
    const r = routes[key];
    if (r && r.status && r.status !== 200) return { ok: false, status: r.status, json: async () => ({ error: r.error }) };
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => r, blob: async () => "b" };
  };
  globalThis.URL.createObjectURL = () => "blob:x"; globalThis.URL.revokeObjectURL = () => {};
  return calls;
}
async function mount(query = {}, routes = {}) {
  const calls = stub({ "/api/audit-logs/": RECORDS, "/api/audit-logs": LOGS, ...routes });
  const { ctx, calls: ctxCalls } = ctxFor(null, { screen: "audit", param: null, query });
  const root = document.createElement("div");
  await render(root, ctx);
  return { root, calls, ctxCalls };
}
const button = (root, text) => root.querySelectorAll("button").find((b) => b.textContent.startsWith(text));
const tick = () => new Promise((r) => setTimeout(r, 10));

test("empty: no audit log yet", async () => {
  const calls = stub({ "/api/audit-logs": { logs: [] } });
  const root = document.createElement("div");
  await render(root, ctxFor(null, { screen: "audit", query: {} }).ctx);
  assert.match(root.textContent, /No audit log yet\. Run the demo or analyze a capture\./);
});
test("picker lists logs; the chosen one is loaded", async () => {
  const { root, calls } = await mount({ log: "other.jsonl" });
  const opts = root.querySelector("select").querySelectorAll("option").map((o) => o.textContent);
  assert.deepEqual(opts, ["audit.jsonl (3 records)", "other.jsonl (1 records)"]);
  assert.ok(calls.some(([, u]) => u === "/api/audit-logs/other.jsonl/records"));
});
test("verify: intact and broken", async () => {
  let { root } = await mount({}, { "/api/verify": { ok: true, bad_line: null, records: 3, log: "audit.jsonl" } });
  button(root, "Verify chain").click(); await tick();
  assert.match(root.textContent, /\[ok\] chain intact \(3 records\)/);
  ({ root } = await mount({}, { "/api/verify": { ok: false, bad_line: 2, records: 3, log: "audit.jsonl" } }));
  button(root, "Verify chain").click(); await tick();
  assert.match(root.textContent, /!! chain broken at line 2/);
});
test("tamper demo shows before/after as text", async () => {
  const { root, calls } = await mount({}, { "/api/tamper-demo": { edited_line: 1, before: '{"v": "<b>FLAGGED</b>"}',
    after: '{"v": "CONSISTENT"}', ok: false, bad_line: 1, original_log_still_ok: true } });
  button(root, "Tamper demo").click(); await tick();
  assert.ok(calls.some(([m, u]) => m === "POST" && u === "/api/tamper-demo?log=audit.jsonl"));
  assert.match(root.textContent, /edited line 1, verify says broken at line 1, original log still intact/);
  assert.match(root.textContent, /<b>FLAGGED<\/b>/);
  assert.equal(root.querySelectorAll("b").length, 0);
});
test("409 goes to the banner", async () => {
  const { root, ctxCalls } = await mount({}, { "/api/verify": { status: 409, error: "an analysis is already running" } });
  button(root, "Verify chain").click(); await tick();
  assert.match(ctxCalls.error, /already running/);
});
test("records table, bad lines and filters", async () => {
  const { root } = await mount();
  const rows = root.querySelector("tbody").querySelectorAll("tr");
  assert.equal(rows.length, 3);
  assert.match(rows[0].textContent, /1.*2026-11-06 03:30:00 UTC.*session.*s1.*!! FLAGGED.*40.*sni_matches_host_header.*abcdef012345/);
  assert.match(rows.map((r) => r.textContent).join("|"), /!! line 2: not a valid record/);
  assert.equal(root.querySelectorAll("img").length, 0);
  assert.ok(matchRecord(RECORDS.records[1], { kind: "flow" }) && !matchRecord(RECORDS.records[0], { kind: "flow" }));
  assert.ok(matchRecord(RECORDS.records[0], { q: "ABCDEF" }) && matchRecord(RECORDS.records[0], { q: "sni_matches" }));
  assert.ok(!matchRecord(RECORDS.records[0], { verdict: "CONSISTENT" }));
  const filtered = (await mount({ verdict: "CONSISTENT" })).root.querySelector("tbody").querySelectorAll("tr");
  assert.equal(filtered.length, 1);
});
test("CSV export downloads the chosen log", async () => {
  const { root, calls } = await mount({ log: "other.jsonl" });
  button(root, "Export CSV").click(); await tick();
  assert.ok(calls.some(([, u]) => u === "/api/audit-logs/other.jsonl/csv"));
});

test("hostile field types never crash the filter", () => {
  assert.equal(matchRecord({ failed_checks: 5, id: 7, hash: null }, { q: "x" }), false);
  assert.equal(matchRecord({ failed_checks: [1, "sni"], id: "a" }, { q: "sni" }), true);
});
