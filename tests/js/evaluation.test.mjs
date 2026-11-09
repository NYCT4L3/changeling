import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { render } = await import("../../crosslayer/gui/static/js/screens/evaluation.js");
import { ctxFor } from "./fixtures.mjs";

const M = (o) => ({ tp: 4, fp: 0, tn: 4, fn: 0, precision: 1, recall: 1, f1: 1, accuracy: 1, false_positive_rate: 0,
                    abstention_rate: 0, anomalous: "1/1", unknown: "0/0", disagreements: 0, ...o });
const SYN = { kind: "synthetic", scenarios: 19, lenient: M({ tp: 11, tn: 7 }), strict: M({ tp: 6, fn: 5, recall: null }),
              caveat: "Synthetic labeled scenarios: this checks the rule logic, not real-world accuracy." };
const REAL = { kind: "real", finished_at: "2026-11-06T03:30:00+00:00", lenient: M({}), strict: M({ fn: 1 }),
  captures: [{ name: "spoof-safari", category: "spoofed", expect: "SUSPICIOUS", flows: 4, decrypted_flows: 4, owned_flows: 4,
               verdicts: [["s1", "SUSPICIOUS"]], out_of_scope_sessions: 2, error: null },
             { name: "gone", category: "benign", expect: null, flows: 0, decrypted_flows: 0, owned_flows: 0, verdicts: [],
               out_of_scope_sessions: 0, error: "capture file not found: x" }],
  caveat: "All real captures come from one Linux laptop, and the attacks were built to hit these checks. This shows the checks work on real traffic; it is not a real-world detection rate." };

function stub(routes) {
  const posts = [];
  globalThis.fetch = async (url, opts = {}) => {
    if (opts.method === "POST") posts.push(url);
    const key = Object.keys(routes).find((k) => url.startsWith(k));
    const body = typeof routes[key] === "function" ? routes[key]() : routes[key];
    return { ok: true, status: 200, json: async () => body };
  };
  return posts;
}
async function mount(query, routes, runs = { running_job: null }) {
  const posts = stub({ "/api/runs": { running_job: runs.running_job, corpus: "ok" },
                       "/api/evaluation?kind=corpus": { kind: "corpus", status: "no_labels", runs: [] }, ...routes });
  const { ctx, calls } = ctxFor(null, { screen: "evaluation", param: null, query }, { runs });
  const root = document.createElement("div");
  await render(root, ctx);
  return { root, calls, posts };
}
const links = (root) => root.querySelector(".tabs").querySelectorAll("a");

test("two tabs, synthetic shows tiles, matrix, metrics and caveat", async () => {
  const { root } = await mount({ tab: "synthetic" }, { "/api/evaluation?kind=synthetic": SYN });
  assert.deepEqual(links(root).map((a) => a.textContent), ["Real labeled captures", "Synthetic scenarios (19)"]);
  assert.equal(links(root)[1].getAttribute("aria-current"), "page");
  assert.match(root.textContent, /TP 11/); assert.match(root.textContent, /TN 7/);
  assert.match(root.textContent, /1\/1anomalous alerted/);
  assert.match(root.textContent, /accuracy/);
  assert.ok(root.textContent.includes(SYN.caveat));
});
test("strict toggle switches the numbers", async () => {
  const { root } = await mount({ tab: "synthetic" }, { "/api/evaluation?kind=synthetic": SYN });
  root.querySelectorAll("button").find((b) => b.textContent === "strict").click();
  assert.match(root.textContent, /FN 5/);
  assert.match(root.textContent, /recall.*—/);
});
test("real tab: not run yet -> Run evaluation, disabled while a job runs", async () => {
  const { root } = await mount({}, { "/api/evaluation?kind=real": { status: "not_run" } });
  assert.equal(links(root)[0].getAttribute("aria-current"), "page");
  const btn = root.querySelectorAll("button").find((b) => b.textContent === "Run evaluation");
  assert.ok(btn && btn.getAttribute("disabled") === null);
  const busy = await mount({}, { "/api/evaluation?kind=real": { status: "not_run" } }, { running_job: { kind: "analyze", job_id: "a" } });
  const b2 = busy.root.querySelectorAll("button").find((b) => b.textContent === "Run evaluation");
  assert.ok(b2.getAttribute("disabled") !== null);
});
test("running the evaluation polls the job then re-renders", async () => {
  let done = false;
  const { root, posts, calls } = await mount({}, {
    "/api/evaluation/real": { job_id: "abcdefabcdef" },
    "/api/jobs/": () => { done = true; return { job_id: "abcdefabcdef", kind: "evaluation", stages: ["load x"], done: true, error: null }; },
    "/api/evaluation?kind=real": () => (done ? REAL : { status: "not_run" }),
  });
  root.querySelectorAll("button").find((b) => b.textContent === "Run evaluation").click();
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(posts, ["/api/evaluation/real"]);
  assert.deepEqual(calls.go, ["#/evaluation?tab=real"]);
});
test("real results: per-capture table with errors marked", async () => {
  const { root } = await mount({ tab: "real" }, { "/api/evaluation?kind=real": REAL });
  const rows = root.querySelector("tbody").querySelectorAll("tr");
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /spoof-safari.*spoofed.*SUSPICIOUS.*4.*! SUSPICIOUS/);
  assert.match(rows[1].textContent, /!! capture file not found: x/);
  assert.ok(root.textContent.includes(REAL.caveat));
  assert.match(root.textContent, /2026-11-06 03:30:00 UTC/);
});

test("a finished evaluation refreshes runs before re-rendering, and stale running_job is ignored", async () => {
  let refreshed = 0, polls = 0;
  const routes = {
    "/api/runs": { running_job: null, corpus: "ok" },
    "/api/jobs/": () => { polls++; return { job_id: "abcdefabcdef", kind: "evaluation", stages: [], done: true, error: null }; },
    "/api/evaluation?kind=real": { status: "not_run" },
  };
  stub(routes);
  const { ctx, calls } = ctxFor(null, { screen: "evaluation", param: null, query: {} },
    { runs: { running_job: { kind: "evaluation", job_id: "abcdefabcdef" } }, refreshRuns: async () => { refreshed++; } });
  const root = document.createElement("div");
  await render(root, ctx);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(polls, 0);                                   // the server says nothing runs: no follow, no loop
  const btn = root.querySelectorAll("button").find((b) => b.textContent === "Run evaluation");
  assert.equal(btn.getAttribute("disabled"), null);
  routes["/api/runs"] = { running_job: { kind: "evaluation", job_id: "abcdefabcdef" } };
  const r2 = document.createElement("div");
  await render(r2, ctx);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(polls, 1); assert.equal(refreshed, 1); assert.deepEqual(calls.go, ["#/evaluation?tab=real"]);
});


// ---- M4: stored labeled runs ----
test("real tab shows the stored-labels panel, empty state", async () => {
  const { root } = await mount({ tab: "real" }, { "/api/evaluation?kind=real": { status: "not_run" } });
  assert.match(root.textContent, /Stored labeled runs \(results DB\)/);
  assert.match(root.textContent, /No labeled runs yet — label a run in History or import labeled captures\./);
});

test("real tab shows the stored-labels tally and runs", async () => {
  const corpus = { kind: "corpus", status: "ok", lenient: M({ tp: 3 }), strict: M({ tp: 2 }), caveat: REAL.caveat,
    runs: [{ run_id: "a".repeat(32), source: "<b>cap</b>", created_at: "2026-11-06T03:30:00+00:00", label: "spoofed",
             category: "chrome-macos-ua", origin: "labels.yaml", sessions_scored: 1 }] };
  const { root } = await mount({ tab: "real" }, { "/api/evaluation?kind=real": { status: "not_run" }, "/api/evaluation?kind=corpus": corpus });
  assert.match(root.textContent, /TP 3/);
  assert.match(root.textContent, /<b>cap<\/b>/);
  assert.equal(root.querySelectorAll("b").length, 0);
  assert.match(root.textContent, /chrome-macos-ua/);
});
