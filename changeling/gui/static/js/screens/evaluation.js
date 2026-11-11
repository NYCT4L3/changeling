// Evaluation: real labeled captures and synthetic scenarios, kept apart,
// each with its caveat. Display only; the real evaluation never writes the DB.

import { el, fmtTime, VERDICT_SYMBOL } from "../dom.js";
import { getJSON, pollJob, postJSON } from "../api.js";
import { confusionMatrix, metricBars } from "../charts.js";

function tile(n, label, tone) {
  return el("div", { class: `tile${tone ? " t-" + tone : ""}` }, el("div", { class: "n" }, String(n)), el("div", { class: "k" }, label));
}

function results(data) {
  let policy = "lenient";
  const host = el("div", {});
  const toggle = el("div", { class: "chips", role: "group", "aria-label": "Alert policy" }, el("span", { class: "k" }, "Policy:"));
  const draw = () => {
    const m = data[policy];
    for (const b of toggle.querySelectorAll("button")) b.setAttribute("aria-pressed", b.textContent === policy ? "true" : "false");
    host.replaceChildren(
      el("div", { class: "tiles" }, tile(`TP ${m.tp}`, "spoofs alerted", "ok"), tile(`FP ${m.fp}`, "benign alerted", m.fp ? "bad" : null),
        tile(`TN ${m.tn}`, "benign passed", "ok"), tile(`FN ${m.fn}`, "spoofs missed", m.fn ? "bad" : null),
        tile(m.anomalous, "anomalous alerted (interception etc.)", null)),
      el("div", { class: "grid two" },
        el("section", { class: "card" }, el("h2", {}, "Confusion matrix"), confusionMatrix(m)),
        el("section", { class: "card" }, el("h2", {}, "Metrics"), metricBars(m))));
  };
  for (const name of ["lenient", "strict"]) {
    toggle.append(el("button", { type: "button", class: "chip", on: { click: () => { policy = name; draw(); } } }, name));
  }
  toggle.append(el("span", { class: "muted" }, " lenient: SUSPICIOUS or FLAGGED counts as an alert; strict: FLAGGED only."));
  draw();
  return [toggle, host];
}

function capturesTable(captures) {
  return el("div", { class: "table-wrap" }, el("table", { class: "data" },
    el("thead", {}, el("tr", {}, ["capture", "category", "expect", "flows", "decrypted", "sessions in scope"].map((c) => el("th", {}, c)))),
    el("tbody", {}, captures.map((c) => el("tr", {},
      el("td", {}, c.name), el("td", {}, c.category), el("td", {}, c.expect || "—"), el("td", {}, String(c.flows)),
      el("td", {}, String(c.decrypted_flows)),
      c.error ? el("td", { class: "cell-bad" }, `!! ${c.error}`)
        : el("td", {}, c.verdicts.length ? c.verdicts.map(([, v]) => `${VERDICT_SYMBOL[v] || "?"} ${v}`).join(", ") : "—",
             c.out_of_scope_sessions ? el("span", { class: "muted" }, ` (+${c.out_of_scope_sessions} out of scope)`) : null))))));
}

// Labels stored in the results DB (History "Label run", or the importer):
// the stored verdicts, tallied with the same policy. Separate from the
// re-analysis above, which never touches the DB.
async function corpusPanel() {
  const data = await getJSON("/api/evaluation?kind=corpus");
  const head = [el("h2", {}, "Stored labeled runs (results DB)"),
    el("p", { class: "muted" }, "Verdicts as stored when each run was analyzed; nothing is re-scored.")];
  if (!data || data.status !== "ok") {
    const text = !data || data.status === "no_labels" || data.status === "missing"
      ? "No labeled runs yet — label a run in History or import labeled captures."
      : `Results database ${data.status}.`;
    return el("section", { class: "card" }, ...head, el("p", {}, text));
  }
  return el("section", { class: "card" }, ...head, el("p", { class: "readonly-note" }, data.caveat), ...results(data),
    el("div", { class: "table-wrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["stored", "source", "label", "category", "from", "sessions scored"].map((c) => el("th", {}, c)))),
      el("tbody", {}, data.runs.map((r) => el("tr", {},
        el("td", {}, fmtTime(r.created_at)), el("td", {}, r.source || "—"), el("td", {}, r.label),
        el("td", {}, r.category || "—"), el("td", {}, r.origin), el("td", {}, r.duplicate_of ? "0 (same capture as another labeled run)" : String(r.sessions_scored))))))));
}

async function realTab(ctx) {
  return [...await reanalysis(ctx), await corpusPanel()];
}

async function reanalysis(ctx) {
  const data = await getJSON("/api/evaluation?kind=real");
  const job = (await getJSON("/api/runs")).running_job;   // fresh: the app's copy can be stale after a job ends
  const status = el("p", { class: "muted", "aria-live": "polite" });
  const btn = el("button", { type: "button", class: "primary", disabled: Boolean(job) }, "Run evaluation");
  const follow = async (jobId) => {
    btn.disabled = true;
    try {
      await pollJob(jobId, (j) => { status.textContent = `running: ${(j.stages || []).join(" → ") || "starting"}`; });
      await ctx.refreshRuns();
      ctx.go("#/evaluation?tab=real");
    } catch (err) {
      ctx.showError(err.message);
      btn.disabled = false;
    }
  };
  btn.addEventListener("click", async () => {
    try {
      const { job_id } = await postJSON("/api/evaluation/real");
      await follow(job_id);
    } catch (err) {
      ctx.showError(err.message);
    }
  });
  if (job && job.kind === "evaluation") follow(job.job_id);
  const intro = el("p", { class: "meta" }, "Re-analyzes every capture in captures/labels.yaml with its own key log. " +
    "Nothing is stored in the results DB.");
  if (data.status === "not_run") {
    return [intro, el("div", { class: "form-row" }, btn, job && job.kind !== "evaluation" ? el("span", { class: "muted" }, "waiting for the running analysis") : null), status];
  }
  return [intro, el("p", { class: "meta" }, `Last evaluated ${fmtTime(data.finished_at)}`),
          el("div", { class: "form-row" }, btn), status, el("p", { class: "readonly-note" }, data.caveat),
          ...results(data), el("section", { class: "card" }, el("h2", {}, "Captures"), capturesTable(data.captures))];
}

async function syntheticTab() {
  const data = await getJSON("/api/evaluation?kind=synthetic");
  return [el("p", { class: "readonly-note" }, data.caveat), ...results(data)];
}

export async function render(root, ctx) {
  const tab = ctx.route.query.tab === "synthetic" ? "synthetic" : "real";
  const tabs = el("nav", { class: "tabs", "aria-label": "Evaluation sets" },
    el("a", { href: "#/evaluation?tab=real", "aria-current": tab === "real" ? "page" : null }, "Real labeled captures"),
    el("a", { href: "#/evaluation?tab=synthetic", "aria-current": tab === "synthetic" ? "page" : null }, "Synthetic scenarios (21)"));
  const body = tab === "real" ? await realTab(ctx) : await syntheticTab();
  root.append(el("h1", { class: "headline" }, "Evaluation"), tabs, ...body.filter(Boolean));
}
