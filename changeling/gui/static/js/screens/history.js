// History: stored runs (reopen read-only), corpus charts, fingerprint lookup.
// Display only: the corpus never feeds a verdict.

import { el, fmtTime, VERDICTS, VERDICT_SYMBOL } from "../dom.js";
import { downloadPost, getJSON, postJSON } from "../api.js";
import { barChart, runVerdictBars } from "../charts.js";

export const FINGERPRINT_LAYERS = ["ja4t", "ja4", "ja4s", "ja4h", "ja4h2", "ja4q", "ja4x"];

const mix = (counts) => VERDICTS.filter((v) => (counts || {})[v]).map((v) => `${VERDICT_SYMBOL[v]} ${counts[v]}`).join("  ") || "—";

export const LABELS = ["benign", "spoofed", "anomalous", "unknown"];

const labelText = (l) => (l ? `${l.label}${l.category ? ` · ${l.category}` : ""}${l.origin === "labels.yaml" ? " (labels.yaml)" : ""}` : "—");

async function reopen(ctx, runId, fromUrl = false) {
  try {
    await ctx.viewRun(runId);
    if (fromUrl && ctx.replace) ctx.replace("#/overview"); else ctx.go("#/overview");
  } catch (err) {
    ctx.showError(err.message || String(err));
  }
}

function runsTable(ctx) {
  const runs = ctx.runs || {};
  const rows = [];
  if (runs.current && !runs.current.stored) {
    rows.push(el("tr", { tabindex: "0", on: { click: () => reopen(ctx, null) } },
      el("td", {}, "current (not stored)"), el("td", {}, runs.current.source || "—"), el("td", {}, "—"), el("td", {}, "—"),
      el("td", {}, "—"), el("td", {}, "—"), el("td", {}, "—")));
  }
  for (const r of runs.runs || []) {
    const open = () => reopen(ctx, r.run_id);
    rows.push(el("tr", { tabindex: "0", "aria-selected": r.run_id === ctx.runId ? "true" : null,
                         on: { click: open, keydown: (e) => { if (e.key === "Enter") open(); } } },
      el("td", {}, fmtTime(r.created_at)), el("td", {}, r.source || "—"), el("td", {}, String(r.flow_count ?? "—")),
      el("td", {}, String(r.session_count ?? "—")), el("td", {}, mix(r.verdict_counts)),
      el("td", {}, r.keylog_used ? "yes" : "no"), el("td", { title: (r.label && r.label.note) || null }, labelText(r.label), noteMark(r.label))));
  }
  if (!rows.length) return el("p", { class: "muted" }, "No runs yet.");
  return el("div", { class: "table-wrap" }, el("table", { class: "data" },
    el("thead", {}, el("tr", {}, ["date", "source", "flows", "sessions", "verdict mix", "key log", "label"]
      .map((c) => el("th", { scope: "col" }, c)))),
    el("tbody", {}, rows)));
}

// Label the run being viewed (History reopens a run; the header shows which).
// A label's note: marked in the table (full text on hover and in the form).
const noteMark = (l) => (l && l.note ? el("span", { class: "muted" }, " · note") : null);

function labelForm(ctx) {
  const run = ((ctx.runs || {}).runs || []).find((r) => r.run_id === ctx.runId);
  const current = run ? run.label : null;
  const reason = !run ? "The run being viewed is not stored (demo runs never are), so it cannot be labeled. Reopen a stored run first."
    : current && current.origin !== "gui" ? "Imported label: edit captures/labels.yaml and import again." : null;
  const select = el("select", { "aria-label": "Actual label" },
    el("option", { value: "" }, "— remove label —"), LABELS.map((l) => el("option", { value: l }, l)));
  select.value = current ? current.label : "";
  const category = el("input", { type: "text", maxlength: 64, placeholder: "category (optional)", "aria-label": "Label category" });
  category.value = current && current.category ? current.category : "";
  const note = el("input", { type: "text", maxlength: 500, placeholder: "note (optional)", "aria-label": "Label note" });
  note.value = current && current.note ? current.note : "";       // saving again must not wipe it
  const status = el("span", { class: "muted", role: "status" });
  const disabled = reason !== null;
  const form = el("form", { class: "form-row", "aria-label": "Label run" },
    el("span", {}, run ? `Label for ${run.source || "unknown source"} (${fmtTime(run.created_at)}):` : "Label run:"),
    select, category, note,
    el("button", { type: "submit", disabled }, "Label run"), status,
    reason ? el("p", { class: "muted" }, reason) : null);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (disabled) return;
    const body = select.value ? { label: select.value, category: category.value || null, note: note.value || null } : { label: null };
    try {
      await postJSON(`/api/runs/${ctx.runId}/label`, JSON.stringify(body));
      status.textContent = "Saved.";
      await ctx.refreshRuns();
      ctx.go("#/history");
    } catch (err) {
      ctx.showError(err.message || String(err));
    }
  });
  return form;
}

// "12 rows from 2 runs: train 10 / test 2; dropped: …" from the X-Dataset-Summary manifest.
export function datasetSummary(m) {
  const sides = Object.values(m.split || {}).reduce((acc, s) => ({ train: acc.train + s.train_rows, test: acc.test + s.test_rows }),
                                                    { train: 0, test: 0 });
  const dropped = [m.dropped_invalid ? `${m.dropped_invalid} invalid` : null,
    m.dropped_no_fingerprint ? `${m.dropped_no_fingerprint} without a fingerprint` : null,
    m.dropped_duplicates ? `${m.dropped_duplicates} duplicates` : null,
    m.dropped_out_of_scope ? `${m.dropped_out_of_scope} outside their label's scope` : null].filter(Boolean).join(", ") || "none";
  return `${m.rows} rows from ${m.runs} runs: train ${sides.train} / test ${sides.test}; dropped: ${dropped}. ` +
    "Split by session, stratified by label; missing values are blank and listed in missing_fields.";
}

function datasetForm(ctx) {
  const seed = el("input", { type: "number", step: "1", "aria-label": "Seed", size: 5 });
  seed.value = "42";
  const fraction = el("input", { type: "number", step: "0.05", min: "0", max: "0.9", "aria-label": "Test fraction", size: 5 });
  fraction.value = "0.2";
  const unlabeled = el("input", { type: "checkbox" });
  const status = el("p", { class: "muted", role: "status" });
  const form = el("form", { class: "form-row", "aria-label": "Build dataset" },
    el("label", {}, "Seed ", seed), el("label", {}, "Test fraction ", fraction),
    el("label", {}, unlabeled, "Include unlabeled runs"),
    el("button", { type: "submit" }, "Build dataset"), status);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = { seed: Number(seed.value), test_fraction: Number(fraction.value), include_unlabeled: Boolean(unlabeled.checked) };
    if (!Number.isInteger(body.seed)) { ctx.showError("Seed must be a whole number."); return; }
    if (!(body.test_fraction >= 0 && body.test_fraction <= 0.9)) { ctx.showError("The test fraction must be between 0 and 0.9."); return; }
    try {
      const headers = await downloadPost("/api/dataset", body, "dataset.csv");
      const raw = headers && headers.get("X-Dataset-Summary");
      status.textContent = raw ? datasetSummary(JSON.parse(raw)) : "Dataset downloaded.";
    } catch (err) {
      ctx.showError(err.message || String(err));
    }
  });
  return form;
}

function lookupForm(ctx) {
  const select = el("select", { "aria-label": "Fingerprint layer" }, FINGERPRINT_LAYERS.map((l) => el("option", { value: l }, l)));
  select.value = "ja4";
  const input = el("input", { type: "text", "aria-label": "Fingerprint value", placeholder: "t13d1516h2_…", maxlength: 128 });
  const out = el("div", {});
  const form = el("form", { class: "form-row", "aria-label": "Fingerprint lookup" }, select, input, el("button", { type: "submit" }, "Look up"));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const value = (input.value || "").trim();
    if (!value) return;
    try {
      const res = await getJSON(`/api/fingerprints?layer=${encodeURIComponent(select.value)}&value=${encodeURIComponent(value)}`);
      out.replaceChildren(res.rows.length
        ? el("div", { class: "table-wrap" }, el("table", { class: "data" },
            el("thead", {}, el("tr", {}, ["time", "run", "src → dst", "SNI", "verdict", "score"].map((c) => el("th", {}, c)))),
            el("tbody", {}, res.rows.map((r) => el("tr", {},
              el("td", {}, fmtTime(r.captured_at)), el("td", {}, String(r.run_id).slice(0, 8)),
              el("td", {}, `${r.src_ip} → ${r.dst_ip}`), el("td", {}, r.sni || "—"),
              el("td", {}, r.verdict ? `${VERDICT_SYMBOL[r.verdict]} ${r.verdict}` : "— not judged"),
              el("td", {}, r.score ?? "—"))))),
            res.truncated ? el("p", { class: "muted" }, `showing the first ${res.rows.length}`) : null)
        : el("p", { class: "muted" }, `${value} was never seen in a stored run.`));
    } catch (err) {
      ctx.showError(err.message || String(err));
    }
  });
  return el("div", {}, form, out);
}

export async function render(root, ctx) {
  if (ctx.route.param) { await reopen(ctx, ctx.route.param, true); return; }
  const corpus = await getJSON("/api/corpus");
  const parts = [
    el("h1", { class: "headline" }, "History"),
    el("p", { class: "meta" }, "Stored runs are read-only: reopening one shows what was decided then; nothing is re-scored."),
    el("section", { class: "card" }, el("h2", {}, "Runs"), runsTable(ctx), labelForm(ctx)),
    el("section", { class: "card" }, el("h2", {}, "Dataset (train/test, CSV)"),
      el("p", { class: "muted" }, "Built from the stored runs (labeled ones unless you include the rest). Read-only on the results DB."),
      datasetForm(ctx)),
  ];
  if (corpus.status !== "ok") {
    const importBtn = el("button", { type: "button", on: { click: async () => {
      try {
        await postJSON("/api/import-labeled");
        ctx.go("#/run");                 // the Run screen follows the running import
      } catch (err) {
        ctx.showError(err.message || String(err));
      }
    } } }, "Import labeled captures");
    parts.push(el("section", { class: "card" }, el("p", {},
      corpus.status === "missing" ? "No corpus yet. Analyze a capture (stored by default) or import labeled captures."
                                  : `Results database ${corpus.status}.`),
      corpus.status === "missing" ? importBtn : null));
  } else {
    const checks = Object.entries(corpus.failed_check_totals || {}).slice(0, 10).map(([label, value]) => ({ label, value, tone: "bad" }));
    parts.push(el("div", { class: "grid two" },
      el("section", { class: "card" }, el("h2", {}, "Session verdicts across runs"), runVerdictBars(corpus.runs)),
      el("section", { class: "card" }, el("h2", {}, "Top failed checks (all stored runs)"),
        barChart(checks, { label: "Top failed checks", width: 640, labelW: 330 })),
      el("section", { class: "card wide" }, el("h2", {}, "Fingerprint seen before?"), lookupForm(ctx))));
  }
  root.append(...parts);
}
