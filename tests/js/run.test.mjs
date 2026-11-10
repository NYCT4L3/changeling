import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { stageState, analyzeQuery, STAGE_MARK } = await import("../../changeling/gui/static/js/screens/run.js");

test("no job yet: everything pending", () => assert.equal(stageState("decide", null), "pending"));
test("latest seen stage runs, earlier ones are done, later pending", () => {
  const job = { stages: ["load", "decide"], done: false };
  assert.equal(stageState("load", job), "done");
  assert.equal(stageState("decide", job), "running");
  assert.equal(stageState("report", job), "pending");
});
test("finished job: unseen stages are skipped (demo never remembers)", () => {
  const job = { stages: ["decide", "audit", "explain", "report"], done: true };
  assert.equal(stageState("report", job), "done");
  assert.equal(stageState("remember", job), "skipped");
});

test("a failed job marks the stage it failed in, not [ok]", () => {
  const job = { stages: ["load", "decide"], done: true, error: "ValueError: x", failed_stage: "decide" };
  assert.equal(stageState("load", job), "done");
  assert.equal(stageState("decide", job), "failed");
  assert.equal(STAGE_MARK.failed, "!!");
});
test("analyze query carries the key-log token, or keylog=0", () => {
  const base = new URLSearchParams({ llm: "0" });
  const q = analyzeQuery(base, { reference: false, keylogToken: "0123456789abcdef", embedded: true, store: false, name: "a.pcap" });
  assert.equal(q.get("keylog"), "0123456789abcdef");
  assert.equal(q.get("store"), "0");
  assert.equal(q.get("embedded"), "1");
  assert.equal(q.get("name"), "a.pcap");
  assert.equal(analyzeQuery(new URLSearchParams(), { keylogToken: null }).get("keylog"), "0");
});

test("one persistent aria-live region; starting a run clears an old banner", async () => {
  const { render } = await import("../../changeling/gui/static/js/screens/run.js");
  let polls = 0;
  globalThis.fetch = async (url) => {
    const body = url === "/api/runs" ? { running_job: null, corpus: "ok" }
      : url === "/api/demo?llm=0&redact=0" ? { job_id: "abcdefabcdef" }
      : { job_id: "abcdefabcdef", kind: "demo", stages: polls++ ? ["decide", "audit"] : ["decide"], done: polls > 2, error: null };
    return { ok: true, status: 200, json: async () => body };
  };
  let hidden = 0;
  const root = document.createElement("div");
  const ctx = { go() {}, showError() {}, hideError: () => { hidden++; }, viewRun: async () => {}, refreshRuns: async () => {} };
  render(root, ctx);
  const live = () => root.querySelectorAll("div").concat(root.querySelectorAll("ol")).filter((n) => n.getAttribute("aria-live"));
  const region = live();
  assert.equal(region.length, 1);
  root.querySelectorAll("button").find((b) => b.textContent === "Run demo").click();
  await new Promise((r) => setTimeout(r, 1300));
  assert.equal(hidden, 1);
  assert.deepEqual(live(), region);
});

// ---- M4: import labeled captures + one poller per job ----
test("import button starts the job and shows its result (no navigation)", async () => {
  const { render } = await import("../../changeling/gui/static/js/screens/run.js");
  const posts = [];
  globalThis.fetch = async (url, opts = {}) => {
    if (opts.method === "POST") posts.push(url);
    const body = url === "/api/runs" ? { running_job: null, corpus: "missing" }
      : url === "/api/import-labeled" ? { job_id: "111111111111" }
      : { job_id: "111111111111", kind: "import", stages: ["import a", "decide"], done: true, error: null,
          result: { imported: 2, refreshed: 1, errors: [{ name: "gone", error: "capture file not found: gone.pcap" }] } };
    return { ok: true, status: 200, json: async () => body };
  };
  const go = []; let refreshed = 0;
  const root = document.createElement("div");
  render(root, { go: (h) => go.push(h), showError() {}, hideError() {}, viewRun: async () => {}, refreshRuns: async () => { refreshed++; } });
  const btn = root.querySelectorAll("button").find((b) => b.textContent === "Import labeled captures");
  assert.ok(btn && btn.getAttribute("disabled") === null);
  btn.click();
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(posts, ["/api/import-labeled"]);
  assert.match(root.textContent, /Imported 2, refreshed 1, 1 error/);
  assert.match(root.textContent, /gone: capture file not found: gone\.pcap/);
  assert.deepEqual(go, []);
  assert.equal(refreshed, 1);
});

test("repeat visits during a job share one poller and navigate once", async () => {
  const { render } = await import("../../changeling/gui/static/js/screens/run.js");
  let polls = 0;
  globalThis.fetch = async (url) => {
    const body = url === "/api/runs" ? { running_job: { job_id: "222222222222", kind: "analyze", stages: ["load"] }, corpus: "ok" }
      : !url.startsWith("/api/jobs/") ? {}          // the live panel's own fetches are not job polls
      : { job_id: "222222222222", kind: "analyze", stages: ["load", "decide"], done: ++polls >= 2, error: null };
    return { ok: true, status: 200, json: async () => body };
  };
  const go = [];
  const ctx = { go: (h) => go.push(h), showError() {}, hideError() {}, viewRun: async () => {}, refreshRuns: async () => {} };
  render(document.createElement("div"), ctx);
  await new Promise((r) => setTimeout(r, 20));
  render(document.createElement("div"), ctx);
  await new Promise((r) => setTimeout(r, 1300));
  assert.deepEqual(go, ["#/overview"]);
  assert.equal(polls, 2);
});

test("a 409 shows the server's text, which names the running job", async () => {
  const { render } = await import("../../changeling/gui/static/js/screens/run.js");
  globalThis.fetch = async (url, opts = {}) => opts.method === "POST"
    ? { ok: false, status: 409, json: async () => ({ error: "A import job is already running. Wait for it to finish." }) }
    : { ok: true, status: 200, json: async () => ({ running_job: null, corpus: "ok" }) };
  let shown = null;
  const root = document.createElement("div");
  render(root, { go() {}, showError: (m) => { shown = m; }, hideError() {}, viewRun: async () => {}, refreshRuns: async () => {} });
  root.querySelectorAll("button").find((b) => b.textContent === "Run demo").click();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(shown, "A import job is already running. Wait for it to finish.");
});

// ---- M5: Live capture panel ----
test("readiness problem renders fix lines as literal text", async () => {
  const { liveReadinessView } = await import("../../changeling/gui/static/js/screens/run.js");
  const node = liveReadinessView({ ok: false, problem: "no_permission", detail: "denied", fix_lines: ["a <b>", "c"], platform: "Linux" });
  const items = node.querySelectorAll("li");
  assert.equal(items.length, 2);
  assert.equal(items[0].textContent, "a <b>");
  assert.equal(node.querySelectorAll("b").length, 0);
  assert.match(node.textContent, /no_permission|permission/);
});

test("readiness ok says where", async () => {
  const { liveReadinessView } = await import("../../changeling/gui/static/js/screens/run.js");
  assert.match(liveReadinessView({ ok: true, problem: null, fix_lines: [], platform: "Linux" }).textContent,
    /^Ready to capture on Linux/);
});

test("live status line copy", async () => {
  const { liveStatusLine } = await import("../../changeling/gui/static/js/screens/run.js");
  const s = { running: true, elapsed_s: 65, packets: 12345, windows: 3, last_pass_at: "2026-11-09T14:30:12Z", out_dir: "/w/live/x" };
  assert.equal(liveStatusLine(s), "Capturing · 1m 05s · 12,345 packets · 3 windows · last pass 14:30:12 UTC · folder /w/live/x");
  assert.equal(liveStatusLine({ ...s, keylog_warning: "can't read k" }),
    "Capturing · 1m 05s · 12,345 packets · 3 windows · last pass 14:30:12 UTC · folder /w/live/x · key log: can't read k");
  assert.equal(liveStatusLine({ ...s, elapsed_s: 9, windows: 1, last_pass_at: null }),
    "Capturing · 9s · 12,345 packets · 1 window · no pass yet · folder /w/live/x");
});

test("live start body validates like the server", async () => {
  const { liveStartBody } = await import("../../changeling/gui/static/js/screens/run.js");
  const form = { iface: "wlo1", window_s: "30", horizon_min: "10", max_min: "60", filter: "tcp or udp", keylog_path: " ", store: true };
  assert.deepEqual(liveStartBody(form), { iface: "wlo1", window_s: 30, horizon_min: 10, max_min: 60, filter: "tcp or udp",
                                          keylog_path: "", store: true });
  assert.deepEqual(liveStartBody({ ...form, window_s: "5" }), { error: "Window must be 10-300 s" });
  assert.deepEqual(liveStartBody({ ...form, horizon_min: "61" }), { error: "Horizon must be 1-60 min" });
  assert.deepEqual(liveStartBody({ ...form, max_min: "1.5" }), { error: "Max duration must be 1-480 min" });
  assert.deepEqual(liveStartBody({ ...form, filter: "x".repeat(201) }), { error: "Filter must be at most 200 characters" });
  assert.deepEqual(liveStartBody({ ...form, iface: "" }), { error: "Choose an interface" });
});

function liveFetch({ ready, runningJob = null, polls = { n: 0 } }) {
  const calls = [];
  globalThis.fetch = async (url) => {
    calls.push(url);
    let body;
    if (url === "/api/runs") body = { running_job: runningJob, corpus: "ok" };
    else if (url === "/api/live/interfaces") body = { interfaces: [{ name: "wlo1", description: "" }] };
    else if (url.startsWith("/api/live/readiness")) body = ready;
    else if (url === "/api/live/status") body = { running: !!runningJob, elapsed_s: 3, packets: 10, windows: 1, last_pass_at: null, out_dir: "/w",
      params: { iface: "eth9", window_s: 45, horizon_min: 5, max_min: 120, filter: "tcp port 443", keylog_path: "/k.log", store: false } };
    else if (url.startsWith("/api/jobs/")) body = { job_id: "abcdefabcdef", kind: "live", stages: ["capture"], done: polls.n++ > 1, error: null };
    else body = {};
    return { ok: true, status: 200, json: async () => body };
  };
  return calls;
}

const tick = (ms) => new Promise((r) => setTimeout(r, ms));
const ctxStub = () => ({ go() {}, showError() {}, hideError() {}, viewRun: async () => {}, refreshRuns: async () => {} });

test("Start is disabled when not ready", async () => {
  const { render } = await import("../../changeling/gui/static/js/screens/run.js");
  liveFetch({ ready: { ok: false, problem: "no_permission", fix_lines: ["x"], platform: "Linux" } });
  const root = document.createElement("div");
  render(root, ctxStub());
  await tick(50);
  assert.ok(root.querySelectorAll("h2").some((h) => h.textContent === "Live capture"));
  const startBtn = root.querySelectorAll("button").find((b) => b.textContent === "Start live capture");
  assert.equal(startBtn.disabled, true);
});

test("a running live job resumes: Stop enabled, status fetched", async () => {
  const { render } = await import("../../changeling/gui/static/js/screens/run.js");
  const calls = liveFetch({ ready: { ok: true, problem: null, fix_lines: [], platform: "Linux" },
                            runningJob: { job_id: "abcdefabcdef", kind: "live", stages: ["capture"], done: false } });
  const root = document.createElement("div");
  render(root, ctxStub());
  await tick(100);
  const stopBtn = root.querySelectorAll("button").find((b) => b.textContent === "Stop");
  assert.equal(stopBtn.disabled, false);
  assert.ok(calls.includes("/api/live/status"));
  // the form shows the RUNNING capture's settings, and no readiness probe ran beside it
  const value = (label) => root.querySelectorAll("input").find((i) => i.getAttribute("aria-label") === label).value;
  assert.equal(value("Window (seconds)"), 45);
  assert.equal(value("Capture filter"), "tcp port 443");
  assert.equal(value("Key log path (optional)"), "/k.log");
  assert.equal(root.querySelectorAll("select")[0].value, "eth9");
  assert.ok(!calls.some((u) => u.startsWith("/api/live/readiness")));
  await tick(1500);                                     // let the poller see the job finish
});

test("live status line shows the latest warning while capturing", async () => {
  const { liveStatusLine } = await import("../../changeling/gui/static/js/screens/run.js");
  const s = { running: true, elapsed_s: 9, packets: 1, windows: 1, last_pass_at: null, out_dir: "/w",
              warnings: ["old", "preview of window 2 failed: ValueError: x"] };
  assert.match(liveStatusLine(s), / · warning: preview of window 2 failed: ValueError: x$/);
  assert.doesNotMatch(liveStatusLine({ ...s, warnings: [] }), /warning/);
});
