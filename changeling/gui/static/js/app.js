// GUI shell: hash router, header, sidebar, error banner, current-run state.
// Display only: everything shown comes from /api/runs* (RunView dicts).

import { clear, fmtTime } from "./dom.js";
import { makeScreenRenderer } from "./render_guard.js";
import { download, getJSON } from "./api.js";
import { applyTheme, currentTheme } from "./theme.js";
import { closeSettings, openSettings } from "./settings.js";
import { switchRun } from "./run_state.js";
import * as runScreen from "./screens/run.js";
import * as overviewScreen from "./screens/overview.js";
import * as sessionsScreen from "./screens/sessions.js";
import * as flowsScreen from "./screens/flows.js";
import * as historyScreen from "./screens/history.js";
import * as evaluationScreen from "./screens/evaluation.js";
import * as auditScreen from "./screens/audit.js";

const SCREENS = {
  run: (root, ctx) => runScreen.render(root, ctx),
  overview: (root, ctx) => overviewScreen.render(root, ctx),
  sessions: (root, ctx) => sessionsScreen.render(root, ctx),
  flows: (root, ctx) => flowsScreen.render(root, ctx),
  history: (root, ctx) => historyScreen.render(root, ctx),
  evaluation: (root, ctx) => evaluationScreen.render(root, ctx),
  audit: (root, ctx) => auditScreen.render(root, ctx),
};

const $ = (id) => document.getElementById(id);
let showScreen = null;   // set in boot(): renders a screen off-DOM, swaps it in only if still current
// runId/view = the run every screen shows: the latest run, or (viewedRunId)
// a stored run reopened from History, read-only.
const state = { runs: null, runId: null, view: null, viewedRunId: null };

// "#/sessions/abc?verdict=FLAGGED" -> {screen: "sessions", param: "abc", query: {verdict: "FLAGGED"}}
export function parseHash(hash) {
  const [path, qs] = (hash || "").replace(/^#\/?/, "").split("?");
  const [screen, ...rest] = path.split("/");
  return { screen: screen || null, param: rest.length ? decodeURIComponent(rest.join("/")) : null,
           query: Object.fromEntries(new URLSearchParams(qs || "")) };
}

function showError(message) {
  $("banner-text").textContent = message;
  $("banner").classList.remove("hidden");
}

function hideError() {
  $("banner").classList.add("hidden");
}

function pickRunId(runs) {
  if (runs.current) return runs.current.run_id;
  return runs.runs && runs.runs.length ? runs.runs[0].run_id : null;
}

async function refreshRuns() {
  state.runs = await getJSON("/api/runs");
  state.runId = state.viewedRunId || pickRunId(state.runs);
  state.view = state.runId ? await getJSON(`/api/runs/${state.runId}`) : null;
  renderHeader();
}

// Reopen a stored run (History) or, with null, go back to the latest run.
async function viewRun(runId) {
  await switchRun(state, runId, refreshRuns);
}

// Navigate without leaving a history entry (a #/history/<id> deep link that
// reopened a run must not reopen it again on Back).
function replace(hash) {
  location.replace(location.href.split("#")[0] + hash);
}

function isReadOnly() {
  return Boolean(state.viewedRunId && state.viewedRunId !== pickRunId(state.runs || {}));
}

function renderHeader() {
  const v = state.view;
  $("run-name").textContent = v
    ? `${v.source || "unknown source"} · ${v.created_at ? fmtTime(v.created_at) : "not stored"}`
    : "no run yet";
  const ro = isReadOnly();
  $("readonly").classList.toggle("hidden", !ro);
  $("readonly-text").textContent = ro && v ? `read-only: stored run from ${fmtTime(v.created_at)}` : "";
  // The Markdown report exists only for the run made in this server session.
  $("btn-report").disabled = !(v && state.runs && state.runs.current && state.runs.current.run_id === state.runId);
  $("btn-csv").disabled = !v;
}

function go(hash) {
  if (location.hash === hash) render(); else location.hash = hash;
}

async function render() {
  const route = parseHash(location.hash);
  const name = SCREENS[route.screen] ? route.screen : (state.view ? "overview" : "run");
  for (const a of document.querySelectorAll("nav a")) {
    if (a.getAttribute("href") === `#/${name}`) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  const ctx = { view: state.view, runs: state.runs, runId: state.runId, route, go, replace, refreshRuns, showError, hideError,
                viewRun, readOnly: isReadOnly() };
  try {
    await showScreen((node) => SCREENS[name](node, ctx));
  } catch (err) {
    clear($("screen"));
    showError(err.message || String(err));
  }
}

async function boot() {
  showScreen = makeScreenRenderer($("screen"));
  const themeSelect = $("theme");
  themeSelect.value = currentTheme();
  themeSelect.addEventListener("change", () => applyTheme(themeSelect.value));
  $("banner-close").addEventListener("click", () => $("banner").classList.add("hidden"));
  $("btn-new").addEventListener("click", () => go("#/run"));
  $("btn-settings").addEventListener("click", () => openSettings({ showError }));
  $("settings").addEventListener("keydown", (e) => { if (e.key === "Escape") closeSettings(); });
  $("btn-back").addEventListener("click", async () => {
    try { await viewRun(null); await render(); } catch (err) { showError(err.message || String(err)); }
  });
  $("btn-report").addEventListener("click", () => download("/api/report", "report.md").catch((e) => showError(e.message)));
  $("btn-csv").addEventListener("click", () =>
    download(`/api/runs/${state.runId}/csv?kind=flows`, "flows.csv").catch((e) => showError(e.message)));
  window.addEventListener("hashchange", render);
  try {
    await refreshRuns();
    const job = state.runs.running_job;
    if (job && !location.hash) location.hash = job.kind === "evaluation" ? "#/evaluation?tab=real" : "#/run";
    if (state.runs.corpus && state.runs.corpus.startsWith("unreadable")) {
      showError(`Results database ${state.runs.corpus}. Past runs are unavailable; new runs work with ` +
                "\"Store in results DB\" unticked (the Run screen unticks it for you).");
    }
  } catch (err) {
    showError(err.message || String(err));
  }
  await render();
}

boot();
