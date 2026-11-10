import { el } from "../dom.js";
import { getJSON, pollJob, postJSON } from "../api.js";

const STAGES = [["capture", "Capture (live windows)"], ["load", "Load capture"], ["decide", "Decide"], ["audit", "Audit"], ["explain", "Explain"],
                ["remember", "Remember"], ["report", "Report"]];

// pending | running | done | failed | skipped for one stage, from the job's seen stages.
export function stageState(name, job) {
  const seen = (job && job.stages) || [];
  if (job && job.done && job.error && job.failed_stage === name) return "failed";
  if (seen.includes(name)) {
    const last = seen[seen.length - 1] === name;
    return last && !job.done ? "running" : "done";
  }
  return job && job.done ? "skipped" : "pending";
}

export const STAGE_MARK = { pending: "·", running: "", done: "[ok]", failed: "!!", skipped: "—" };

// The analyze request's query: LLM options (`base`) + the Run-screen toggles.
// `keylogToken` is what POST /api/keylog returned for THIS upload (or null).
export function analyzeQuery(base, { reference = false, keylogToken = null, embedded = true, store = true, name } = {}) {
  const q = new URLSearchParams(base);
  q.set("reference", reference ? "1" : "0");
  q.set("keylog", keylogToken || "0");
  q.set("embedded", embedded ? "1" : "0");
  q.set("store", store ? "1" : "0");
  if (name) q.set("name", name);             // display only: the server keeps the basename, never a path
  return q;
}

// The import job: which capture it is on, then the tally.
export function importStatus(job) {
  if (!job || !job.done) return el("p", { class: "muted" }, `Importing labeled captures… ${(job && job.stage) || "starting"}`);
  const r = job.result || {};
  const errors = r.errors || [];
  return el("div", {},
    el("p", {}, `Imported ${r.imported || 0}, refreshed ${r.refreshed || 0}, ${errors.length} error${errors.length === 1 ? "" : "s"}. ` +
      "Labels come from captures/labels.yaml; History shows the runs."),
    errors.length ? el("ul", {}, errors.map((e) => el("li", { class: "error-text" }, `${e.name}: ${e.error}`))) : null);
}

// ---- Live capture (M5) ----
const LIVE_LIMITS = [["window_s", 10, 300, "Window must be 10-300 s"], ["horizon_min", 1, 60, "Horizon must be 1-60 min"],
                     ["max_min", 1, 480, "Max duration must be 1-480 min"]];

// The readiness banner: "Ready…" or the problem plus the OS's fix lines (always as text).
export function liveReadinessView(r) {
  if (r && r.ok) return el("p", {}, `Ready to capture on ${r.platform || "this system"}.`);
  const problem = (r && r.problem) || "unknown";
  return el("div", {},
    el("p", { class: "error-text" }, `Live capture is not ready (${problem})${r && r.detail ? ": " + r.detail : ""}`),
    (r && r.fix_lines && r.fix_lines.length)
      ? el("ol", {}, r.fix_lines.map((line) => el("li", {}, line))) : null,
    el("p", { class: "muted" }, "Capture permission is granted once, with your system's Wireshark step; this program never changes your system."));
}

function duration(seconds) {
  const t = Math.max(0, Math.floor(seconds || 0));
  const h = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), s = t % 60;
  const pad = (n) => String(n).padStart(2, "0");
  if (h) return `${h}h ${pad(m)}m ${pad(s)}s`;
  return m ? `${m}m ${pad(s)}s` : `${s}s`;
}

export function liveStatusLine(st) {
  if (!st) return "";
  const windows = st.windows || 0;
  const last = st.last_pass_at ? `last pass ${String(st.last_pass_at).slice(11, 19)} UTC` : "no pass yet";
  const parts = [st.running === false ? "Stopped" : "Capturing", duration(st.elapsed_s),
                 `${(st.packets || 0).toLocaleString("en-US")} packets`, `${windows} window${windows === 1 ? "" : "s"}`,
                 last, `folder ${st.out_dir || "—"}`];
  if (st.keylog_warning) parts.push(`key log: ${st.keylog_warning}`);
  const warnings = st.warnings || [];      // e.g. a preview pass that failed: shown now, not only at the end
  if (warnings.length) parts.push(`warning: ${warnings[warnings.length - 1]}`);
  return parts.join(" · ");
}

// The POST /api/live/start body, or {error} (same limits as the server).
export function liveStartBody(form) {
  if (!form.iface) return { error: "Choose an interface" };
  const body = { iface: form.iface };
  for (const [name, low, high, message] of LIVE_LIMITS) {
    const n = Number(String(form[name]).trim());
    if (!Number.isInteger(n) || n < low || n > high) return { error: message };
    body[name] = n;
  }
  const filter = String(form.filter || "").trim() || "tcp or udp";
  if (filter.length > 200) return { error: "Filter must be at most 200 characters" };
  return { ...body, filter, keylog_path: String(form.keylog_path || "").trim(), store: !!form.store };
}

function livePanel(ctx) {
  const readiness = el("div", { class: "readiness" }, el("p", { class: "muted" }, "Checking whether dumpcap can capture…"));
  const iface = el("select", { "aria-label": "Interface" });
  const num = (value, label, min, max) => el("input", { type: "number", value, min, max, step: 1, "aria-label": label, size: 5 });
  const windowS = num(30, "Window (seconds)", 10, 300);
  const horizon = num(10, "Horizon (minutes)", 1, 60);
  const maxMin = num(60, "Max duration (minutes)", 1, 480);
  const filter = el("input", { type: "text", value: "tcp or udp", maxlength: 200, "aria-label": "Capture filter", size: 16 });
  const keylogPath = el("input", { type: "text", placeholder: "~/sslkeys.log", "aria-label": "Key log path (optional)", size: 18 });
  const store = el("input", { type: "checkbox", checked: true });
  const btnStart = el("button", { type: "button", class: "primary", disabled: true }, "Start live capture");
  const btnStop = el("button", { type: "button", disabled: true }, "Stop");
  const status = el("p", { class: "muted", role: "status" });
  let ready = false, running = false, lastWindows = 0;

  const sync = () => { btnStart.disabled = !ready || running; btnStop.disabled = !running; };
  async function check() {
    try {
      const r = await getJSON("/api/live/readiness?iface=" + encodeURIComponent(iface.value || ""));
      ready = !!r.ok;
      readiness.replaceChildren(liveReadinessView(r));
    } catch (err) {
      ready = false;
      readiness.replaceChildren(liveReadinessView({ ok: false, problem: "unreachable", detail: err.message }));
    }
    sync();
  }
  async function tick() {           // one status fetch per job poll; previews refresh the shown run
    try {
      const st = await getJSON("/api/live/status");
      status.textContent = liveStatusLine(st);
      if ((st.windows || 0) > lastWindows) {
        lastWindows = st.windows;
        await ctx.refreshRuns();
      }
    } catch { /* the next poll tries again */ }
  }
  const setRunning = (on) => { running = on; if (!on) lastWindows = 0; sync(); };
  // A capture that is already running (page reloaded, screen revisited): show
  // ITS settings, not the defaults, so what the form says is what is running.
  const restore = (p) => {
    if (!p) return;
    if (p.iface && !Array.from(iface.querySelectorAll("option")).some((o) => o.value === p.iface)) iface.append(el("option", { value: p.iface }, p.iface));
    if (p.iface) iface.value = p.iface;
    windowS.value = p.window_s; horizon.value = p.horizon_min; maxMin.value = p.max_min;
    filter.value = p.filter || "tcp or udp"; keylogPath.value = p.keylog_path || ""; store.checked = !!p.store;
  };
  const noStore = () => { store.checked = false; };

  iface.addEventListener("change", check);
  btnStop.addEventListener("click", async () => {
    btnStop.disabled = true;
    status.textContent = "Stopping: analyzing the whole capture once…";
    try { await postJSON("/api/live/stop"); } catch (err) { ctx.showError(err.message); sync(); }
  });

  (async () => {
    try {
      const { interfaces } = await getJSON("/api/live/interfaces");
      iface.replaceChildren(...interfaces.map((i) => el("option", { value: i.name },
        i.description ? `${i.description} (${i.name})` : i.name)));
    } catch { /* readiness explains */ }
    // The readiness probe is a 1-second capture of its own: never run it
    // beside a capture that is already going (which proves readiness anyway).
    let st = null;
    try { st = await getJSON("/api/live/status"); } catch { /* treated as not running */ }
    if (st && st.running) {
      restore(st.params);
      ready = true;
      readiness.replaceChildren(el("p", {}, "A live capture is running."));
      sync();
      return;
    }
    await check();
  })();

  const node = el("section", { class: "card" },
    el("h2", {}, "Live capture"),
    el("p", { class: "muted" }, "Records with Wireshark's dumpcap in rolling windows. Every window the last minutes are " +
      "re-analyzed as a preview (never stored); Stop analyzes the whole capture once and stores it as one run."),
    readiness,
    el("div", { class: "form-row" }, el("label", {}, "Interface ", iface), el("label", {}, "Window (s) ", windowS),
      el("label", {}, "Horizon (min) ", horizon), el("label", {}, "Max (min) ", maxMin)),
    el("div", { class: "form-row" }, el("label", {}, "Filter ", filter), el("label", {}, "Key log path ", keylogPath),
      el("label", {}, store, "Store in results DB")),
    el("div", { class: "form-row" }, btnStart, btnStop),
    status);
  const form = () => ({ iface: iface.value, window_s: windowS.value, horizon_min: horizon.value, max_min: maxMin.value,
                        filter: filter.value, keylog_path: keylogPath.value, store: store.checked });
  return { node, btnStart, form, tick, setRunning, setReady: sync, noStore };
}

// One poller per job, shared by every render of this screen (leaving and coming
// back during a job must not stack pollers or navigate twice).
let active = null;   // {jobId, onJob, promise}

function followJob(kind, jobId, onJob, ctx) {
  if (active && active.jobId === jobId) {
    active.onJob = onJob;              // the newest screen gets the updates
    return active.promise;
  }
  const entry = { jobId, onJob };
  entry.promise = (async () => {
    try {
      const job = await pollJob(jobId, (j) => entry.onJob(j));
      if (kind === "import") {          // the import stores runs; it isn't "the" run to show
        await ctx.refreshRuns();
        return job;
      }
      await ctx.viewRun(null);          // a finished run is the one to show, even after reopening an old one
      ctx.go("#/overview");
      return job;
    } finally {
      if (active === entry) active = null;
    }
  })();
  active = entry;
  return entry.promise;
}

function stageList(kind, job) {
  const list = el("ol", { class: "stages" });
  for (const [name, label] of STAGES) {
    if (name === "load" && kind !== "analyze" && kind !== "live") continue;
    if (name === "capture" && kind !== "live") continue;
    const state = stageState(name, job);
    list.append(el("li", { class: state },
      el("span", { class: "mark" }, state === "running" ? el("span", { class: "spinner", "aria-hidden": "true" }) : STAGE_MARK[state]),
      el("span", {}, label), el("span", { class: "muted" },
        state === "skipped" ? "(skipped)" : state === "running" ? "(running)" : state === "failed" ? "(failed)" : "")));
  }
  return list;
}

export function render(root, ctx) {
  const pcap = el("input", { type: "file", accept: ".pcap,.pcapng,.cap", "aria-label": "Capture file" });
  const keylog = el("input", { type: "file", "aria-label": "TLS key log (optional)" });
  const check = (label, on = false) => {
    const box = el("input", { type: "checkbox", checked: on });
    return [box, el("label", {}, box, label)];
  };
  const [llm, llmLabel] = check("Explain with the local LLM (Ollama)");
  const [redact, redactLabel] = check("Redact IPs sent to the LLM");
  const model = el("input", { type: "text", value: "qwen2.5:14b", "aria-label": "LLM model", size: 14 });
  const [ref, refLabel] = check("Reference labels");
  const [embedded, embLabel] = check("Use keys embedded in pcapng", true);
  const [store, storeLabel] = check("Store in results DB", true);
  const storeNote = el("span", { class: "muted" });
  const progress = el("div", { class: "progress", "aria-live": "polite" });   // one region, updated in place
  const btnDemo = el("button", { type: "button" }, "Run demo");
  const btnAnalyze = el("button", { type: "button", class: "primary" }, "Analyze");
  const btnImport = el("button", { type: "button", title: "Analyze every capture in captures/labels.yaml and store it with its label" },
                       "Import labeled captures");

  const llmQuery = () => {
    const q = new URLSearchParams({ llm: llm.checked ? "1" : "0", redact: redact.checked ? "1" : "0" });
    if (llm.checked && model.value.trim()) q.set("model", model.value.trim());
    return q;
  };
  const live = livePanel(ctx);
  const setBusy = (on) => {
    for (const b of [btnDemo, btnAnalyze, btnImport]) b.disabled = on;
    if (on) live.btnStart.disabled = true; else live.setReady();
  };

  const show = (kind, job) => {
    progress.replaceChildren(kind === "import" ? importStatus(job) : stageList(kind, job));
    if (kind === "live") {
      live.setRunning(!(job && job.done) && !(job && (job.stages || []).includes("load")));
      live.tick();
    }
  };
  const follow = (kind, jobId) => followJob(kind, jobId, (job) => show(kind, job), ctx);

  async function start(kind, begin) {
    setBusy(true);
    if (ctx.hideError) ctx.hideError();       // an old error is not about this run
    show(kind, null);
    try {
      const { job_id } = await begin();
      await follow(kind, job_id);
      return;
    } catch (err) {
      ctx.showError(err.message);
    } finally {
      setBusy(false);
    }
  }

  btnImport.addEventListener("click", () => start("import", () => postJSON("/api/import-labeled")));
  live.btnStart.addEventListener("click", () => {
    const body = liveStartBody(live.form());
    if (body.error) { ctx.showError(body.error); return; }
    start("live", () => postJSON("/api/live/start", JSON.stringify(body)));
  });
  btnDemo.addEventListener("click", () => start("demo", () => postJSON("/api/demo?" + llmQuery())));
  btnAnalyze.addEventListener("click", () => {
    const file = pcap.files && pcap.files[0];
    if (!file) { ctx.showError("Choose a capture file first."); return; }
    const keys = keylog.files && keylog.files[0];
    start("analyze", async () => {
      const keylogToken = keys ? (await postJSON("/api/keylog", keys)).token : null;
      const q = analyzeQuery(llmQuery(), { reference: ref.checked, keylogToken, embedded: embedded.checked,
                                           store: store.checked, name: file.name });
      return postJSON("/api/analyze?" + q, file);
    });
  });

  root.append(
    el("section", { class: "card" },
      el("h2", {}, "Analyze a capture"),
      el("p", { class: "muted" }, "A pcap or pcapng, plus an optional TLS key log (SSLKEYLOGFILE) to decrypt your own traffic. " +
        "The key log is stored owner-only, used once, then deleted."),
      el("div", { class: "form-row" }, el("label", {}, "Capture ", pcap), el("label", {}, "Key log ", keylog)),
      el("div", { class: "form-row" }, refLabel, embLabel, storeLabel, storeNote),
      el("div", { class: "form-row" }, llmLabel, redactLabel, el("label", {}, "Model ", model)),
      el("div", { class: "form-row" }, btnAnalyze, btnDemo, btnImport),
      el("p", { class: "muted" }, "The demo runs the 19 labeled synthetic scenarios. It checks rule logic, not real-world " +
        "accuracy, and is never stored in the results DB."),
      progress),
    live.node);

  // A job may already be running (started before a reload, or before leaving
  // this screen): show its stages and keep the buttons disabled until it ends.
  (async () => {
    let runs;
    try { runs = await getJSON("/api/runs"); } catch { return; }
    if (runs.corpus && runs.corpus.startsWith("unreadable")) {
      store.checked = false;
      live.noStore();          // a live capture would otherwise be refused at Start for the same reason
      storeNote.textContent = "The results DB is unreadable, so this run will not be stored.";
    }
    const job = runs.running_job;
    if (!job) return;
    if (!["demo", "analyze", "import", "live"].includes(job.kind)) {   // e.g. the real-capture evaluation: its own screen follows it
      setBusy(true);
      storeNote.textContent = `A ${job.kind} job is running; analysis is available when it finishes.`;
      try { await pollJob(job.job_id); } catch { /* reported on its own screen */ } finally { setBusy(false); storeNote.textContent = ""; }
      return;
    }
    setBusy(true);
    show(job.kind, job);
    try {
      await follow(job.kind, job.job_id);
    } catch (err) {
      ctx.showError(err.message);
    } finally {
      setBusy(false);
    }
  })();
}
