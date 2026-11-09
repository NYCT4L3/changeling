import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { render } = await import("../../crosslayer/gui/static/js/screens/history.js");
import { ctxFor, runView } from "./fixtures.mjs";

const RUNS = {
  current: { run_id: "current", source: "demo", created_at: null, stored: false },
  runs: [{ run_id: "a".repeat(32), created_at: "2026-11-06T03:30:00+00:00", source: "<b>x.pcap</b>", keylog_used: true,
           flow_count: 7, session_count: 2, verdict_counts: { CONSISTENT: 1, FLAGGED: 1 }, summary_source: "rules" }],
  corpus: "ok", running_job: null,
};
const CORPUS = { status: "ok", verdict_totals: { CONSISTENT: 1, FLAGGED: 1 },
  failed_check_totals: { sni_matches_host_header: 3 },
  runs: [{ run_id: "a".repeat(32), created_at: "2026-11-06T03:30:00+00:00", source: "x", verdict_counts: { FLAGGED: 1 } }] };

function stubFetch(routes) {
  const seen = [];
  globalThis.fetch = async (url) => {
    seen.push(url);
    const key = Object.keys(routes).find((k) => url.startsWith(k));
    return { ok: true, status: 200, json: async () => routes[key] };
  };
  return seen;
}
async function mount(runs = RUNS, corpus = CORPUS, route = {}) {
  const seen = stubFetch({ "/api/corpus": corpus, "/api/fingerprints": { rows: [], truncated: false, status: "ok" } });
  const { ctx, calls } = ctxFor(runView(), { screen: "history", param: null, query: {}, ...route }, { runs });
  const root = document.createElement("div");
  await render(root, ctx);
  return { root, calls, seen };
}

test("runs table with current first, verdict mix as text", async () => {
  const { root } = await mount();
  const rows = root.querySelector("tbody").querySelectorAll("tr");
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /current \(not stored\)/);
  assert.match(rows[1].textContent, /2026-11-06 03:30:00 UTC/);
  assert.match(rows[1].textContent, /<b>x\.pcap<\/b>/);
  assert.match(rows[1].textContent, /\[ok\] 1/); assert.match(rows[1].textContent, /!! 1/);
  assert.match(rows[1].textContent, /yes/);
  assert.equal(root.querySelectorAll("b").length, 0);
});
test("clicking a stored run reopens it read-only on Overview", async () => {
  const { root, calls } = await mount();
  root.querySelector("tbody").querySelectorAll("tr")[1].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(calls.viewRun, "a".repeat(32));
  assert.deepEqual(calls.go, ["#/overview"]);
});
test("route param reopens directly, replacing the history entry (Back does not re-reopen)", async () => {
  const replaced = [];
  const seen = stubFetch({ "/api/corpus": CORPUS });
  const { ctx, calls } = ctxFor(runView(), { screen: "history", param: "a".repeat(32), query: {} },
                                { runs: RUNS, replace: (h) => replaced.push(h) });
  await render(document.createElement("div"), ctx);
  assert.equal(calls.viewRun, "a".repeat(32));
  assert.deepEqual(replaced, ["#/overview"]);
  assert.deepEqual(calls.go, []);
  assert.ok(seen);
});
test("corpus charts and fingerprint lookup", async () => {
  const { root, seen } = await mount();
  assert.match(root.textContent, /Session verdicts across runs/);
  assert.match(root.textContent, /sni_matches_host_header/);
  const form = root.querySelectorAll("form").find((f) => f.getAttribute("aria-label") === "Fingerprint lookup");
  const [select] = form.querySelectorAll("select");
  assert.equal(select.querySelectorAll("option").length, 7);
  form.querySelector("input").value = "t13d";
  form.dispatch("submit");
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(seen.includes("/api/fingerprints?layer=ja4&value=t13d"), seen.join(" "));
  assert.match(root.textContent, /never seen/);
});
test("missing corpus says so and offers no charts", async () => {
  const { root } = await mount({ current: null, runs: [], corpus: "missing" }, { status: "missing", runs: [] });
  assert.match(root.textContent, /No corpus yet\. Analyze a capture \(stored by default\) or import labeled captures\./);
  assert.ok(!/Session verdicts across runs/.test(root.textContent));
});
// ---- M4: Label run ----
const RID = "a".repeat(32);
function labelFetch(routes, posts) {
  globalThis.fetch = async (url, opts = {}) => {
    if (opts.method === "POST") {
      posts.push({ url, body: JSON.parse(opts.body) });
      return { ok: true, status: 200, json: async () => ({ run_id: RID, label: "spoofed" }) };
    }
    const key = Object.keys(routes).find((k) => url.startsWith(k));
    return { ok: true, status: 200, json: async () => routes[key] };
  };
}
async function mountLabel(runs, runId = RID) {
  const posts = [];
  labelFetch({ "/api/corpus": CORPUS }, posts);
  let refreshed = 0;
  const { ctx, calls } = ctxFor(runView(), { screen: "history", param: null, query: {} },
                                { runs, runId, refreshRuns: async () => { refreshed++; } });
  const root = document.createElement("div");
  await render(root, ctx);
  const form = root.querySelectorAll("form").find((f) => f.getAttribute("aria-label") === "Label run");
  return { root, form, posts, calls, refreshed: () => refreshed };
}

test("label form posts and refreshes", async () => {
  const { form, posts, calls, refreshed } = await mountLabel(RUNS);
  const [select] = form.querySelectorAll("select");
  select.value = "spoofed";
  const [category, note] = form.querySelectorAll("input");
  category.value = "sni-host"; note.value = "by hand";
  form.dispatch("submit");
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(posts, [{ url: `/api/runs/${RID}/label`, body: { label: "spoofed", category: "sni-host", note: "by hand" } }]);
  assert.equal(refreshed(), 1);
  assert.deepEqual(calls.go, ["#/history"]);
});

test("remove label posts null", async () => {
  const { form, posts } = await mountLabel(RUNS);
  form.querySelector("select").value = "";
  form.dispatch("submit");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(posts[0].body.label, null);
});

test("label is rendered as text in the runs table", async () => {
  const runs = { ...RUNS, runs: [{ ...RUNS.runs[0], label: { label: "spoofed", category: "<img src=x onerror=alert(1)>", origin: "gui" } }] };
  const { root } = await mountLabel(runs);
  assert.equal(root.querySelectorAll("img").length, 0);
  assert.match(root.querySelector("tbody").textContent, /spoofed · <img src=x onerror=alert\(1\)>/);
});

test("imported label: form disabled with the reason", async () => {
  const runs = { ...RUNS, runs: [{ ...RUNS.runs[0], label: { label: "spoofed", category: null, origin: "labels.yaml" } }] };
  const { root, form } = await mountLabel(runs);
  assert.ok(form.querySelector("button").getAttribute("disabled") !== null);
  assert.match(root.textContent, /\(labels\.yaml\)/);
  assert.match(form.textContent, /edit captures\/labels\.yaml and import again/);
});

test("current unstored run cannot be labeled", async () => {
  const { form } = await mountLabel(RUNS, "current");
  assert.ok(form.querySelector("button").getAttribute("disabled") !== null);
  assert.match(form.textContent, /not stored/);
});

test("missing corpus offers import, which starts the job and shows it on the Run screen", async () => {
  const posts = [];
  labelFetch({ "/api/corpus": { status: "missing", runs: [] } }, posts);
  const { ctx, calls } = ctxFor(runView(), { screen: "history", param: null, query: {} },
                                { runs: { current: null, runs: [], corpus: "missing" } });
  const root = document.createElement("div");
  await render(root, ctx);
  const btn = root.querySelectorAll("button").find((b) => b.textContent === "Import labeled captures");
  assert.ok(btn);
  btn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(posts[0].url, "/api/import-labeled");
  assert.deepEqual(calls.go, ["#/run"]);
});

test("build dataset downloads the CSV and shows the summary", async () => {
  const posts = [];
  const summary = { rows: 12, runs: 2, labeled_runs: 2, dropped_invalid: 0, dropped_no_fingerprint: 1, dropped_duplicates: 3,
                    split: { spoofed: { train_groups: 4, test_groups: 1, train_rows: 8, test_rows: 2 },
                             benign: { train_groups: 1, test_groups: 0, train_rows: 2, test_rows: 0 } } };
  globalThis.fetch = async (url, opts = {}) => {
    if (opts.method === "POST") {
      posts.push({ url, body: JSON.parse(opts.body) });
      return { ok: true, status: 200, blob: async () => "csv",
               headers: { get: (k) => ({ "Content-Disposition": 'attachment; filename="dataset_x.csv"',
                                         "X-Dataset-Summary": JSON.stringify(summary) })[k] || null } };
    }
    return { ok: true, status: 200, json: async () => (url.startsWith("/api/corpus") ? CORPUS : {}) };
  };
  globalThis.URL.createObjectURL = () => "blob:x";
  globalThis.URL.revokeObjectURL = () => {};
  const { ctx } = ctxFor(runView(), { screen: "history", param: null, query: {} }, { runs: RUNS });
  const root = document.createElement("div");
  await render(root, ctx);
  const form = root.querySelectorAll("form").find((f) => f.getAttribute("aria-label") === "Build dataset");
  const [seed, fraction, unlabeled] = form.querySelectorAll("input");
  seed.value = "7"; fraction.value = "0.25"; unlabeled.checked = true;
  form.dispatch("submit");
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(posts, [{ url: "/api/dataset", body: { seed: 7, test_fraction: 0.25, include_unlabeled: true } }]);
  assert.match(form.textContent, /12 rows from 2 runs: train 10 \/ test 2; dropped: 1 without a fingerprint, 3 duplicates/);
});

test("build dataset rejects a bad test fraction before posting", async () => {
  const posts = [];
  labelFetch({ "/api/corpus": CORPUS }, posts);
  const { ctx, calls } = ctxFor(runView(), { screen: "history", param: null, query: {} }, { runs: RUNS });
  const root = document.createElement("div");
  await render(root, ctx);
  const form = root.querySelectorAll("form").find((f) => f.getAttribute("aria-label") === "Build dataset");
  form.querySelectorAll("input")[1].value = "2";
  form.dispatch("submit");
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(posts, []);
  assert.match(calls.error, /test fraction/);
});
