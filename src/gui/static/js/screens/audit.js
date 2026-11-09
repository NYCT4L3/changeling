// Audit: pick a hash-chained audit log, verify it, run the tamper demo (on a
// COPY), and search/filter/export its records. Record fields are text only.

import { el, fmtTime, VERDICT_SYMBOL } from "../dom.js";
import { download, getJSON, postJSON } from "../api.js";
import { paginate } from "../filters.js";
import { pager } from "../widgets.js";

const KEYS = ["verdict", "kind", "q"];

export function matchRecord(r, f) {
  if (f.verdict && r.verdict !== f.verdict) return false;
  if (f.kind && r.kind !== f.kind) return false;
  if (f.q) {
    const needle = f.q.toLowerCase();
    const checks = Array.isArray(r.failed_checks) ? r.failed_checks : [];   // hostile logs can hold any type
    const hay = [r.id, r.hash, ...checks].filter((x) => typeof x === "string");
    if (!hay.some((s) => s.toLowerCase().includes(needle))) return false;
  }
  return true;
}

const busyText = (err) => (err.message || String(err));

function hashFor(log, f) {
  const q = new URLSearchParams();
  if (log && log !== "audit.jsonl") q.set("log", log);
  for (const k of KEYS) if (f[k]) q.set(k, f[k]);
  const s = q.toString();
  return s ? `#/audit?${s}` : "#/audit";
}

export async function render(root, ctx) {
  const { logs } = await getJSON("/api/audit-logs");
  if (!logs.length) {
    root.append(el("h1", { class: "headline" }, "Audit"),
      el("section", { class: "card" }, el("p", {}, "No audit log yet. Run the demo or analyze a capture.")));
    return;
  }
  const query = ctx.route.query;
  const name = logs.some((l) => l.name === query.log) ? query.log : logs[0].name;
  const filters = Object.fromEntries(KEYS.filter((k) => query[k]).map((k) => [k, query[k]]));
  const enc = encodeURIComponent(name);
  const data = await getJSON(`/api/audit-logs/${enc}/records`);

  const picker = el("select", { "aria-label": "Audit log", on: { change: () => ctx.go(hashFor(picker.value, filters)) } },
    logs.map((l) => el("option", { value: l.name }, `${l.name} (${l.records} records)`)));
  picker.value = name;
  const result = el("div", { "aria-live": "polite" });

  const verify = async () => {
    try {
      const r = await postJSON(`/api/verify?log=${enc}`);
      result.replaceChildren(el("p", { class: r.ok ? "" : "cell-bad" },
        r.ok ? `[ok] chain intact (${r.records} records)` : `!! chain broken at line ${r.bad_line}`));
    } catch (err) { ctx.showError(busyText(err)); }
  };
  const tamper = async () => {
    try {
      const r = await postJSON(`/api/tamper-demo?log=${enc}`);
      if (r.error) { ctx.showError(r.error); return; }
      result.replaceChildren(
        el("p", {}, `Tamper demo on a copy: edited line ${r.edited_line}, verify says ` +
          (r.ok ? "intact (!! the edit was not detected)" : `broken at line ${r.bad_line}`) +
          `, original log ${r.original_log_still_ok ? "still intact" : "!! also broken"}.`),
        el("div", { class: "muted" }, "before"), el("pre", { class: "line" }, r.before),
        el("div", { class: "muted" }, "after"), el("pre", { class: "line" }, r.after));
    } catch (err) { ctx.showError(busyText(err)); }
  };

  const records = data.records.filter((r) => matchRecord(r, filters));
  const bad = Object.keys(filters).length ? [] : data.bad_lines;
  const rows = [...records.map((r) => ({ r })), ...bad.map((n) => ({ bad: n }))]
    .sort((a, b) => (a.r ? a.r.line : a.bad) - (b.r ? b.r.line : b.bad));
  let page = 1;
  const tableHost = el("div", { class: "table-wrap" });
  const pagerHost = el("div", {});
  const draw = () => {
    const p = paginate(rows, page);
    tableHost.replaceChildren(el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["line", "time", "kind", "id", "verdict", "score", "failed checks", "hash"].map((c) => el("th", {}, c)))),
      el("tbody", {}, p.rows.map((x) => x.bad
        ? el("tr", {}, el("td", {}, String(x.bad)), el("td", { class: "cell-bad", colspan: "7" }, `!! line ${x.bad}: not a valid record`))
        : el("tr", { class: x.r.verdict === "FLAGGED" ? "fail-row" : null },
            el("td", {}, String(x.r.line)), el("td", {}, fmtTime(x.r.logged_at)), el("td", {}, String(x.r.kind ?? "—")),
            el("td", {}, String(x.r.id ?? "—")),
            el("td", {}, x.r.verdict ? `${VERDICT_SYMBOL[x.r.verdict] || "?"} ${x.r.verdict}` : "—"),
            el("td", {}, String(x.r.score ?? "—")),
            el("td", {}, Array.isArray(x.r.failed_checks) && x.r.failed_checks.length ? x.r.failed_checks.join(", ") : "—"),
            el("td", { title: String(x.r.hash ?? "") }, String(x.r.hash ?? "—").slice(0, 12)))))));
    pagerHost.replaceChildren(...[pager(p, (n) => { page = n; draw(); })].filter(Boolean));
  };
  draw();

  const chip = (key, value, label) => {
    const on = filters[key] === value;
    const next = { ...filters };
    if (on) delete next[key]; else next[key] = value;
    return el("button", { type: "button", class: "chip", "aria-pressed": on ? "true" : "false",
                          on: { click: () => ctx.go(hashFor(name, next)) } }, label);
  };
  const search = el("input", { type: "search", "aria-label": "Search records", placeholder: "Search id, check, hash",
                               value: filters.q || "" });
  search.addEventListener("change", () => ctx.go(hashFor(name, { ...filters, q: search.value.trim() || undefined })));

  root.append(
    el("h1", { class: "headline" }, "Audit"),
    el("p", { class: "meta" }, "Every verdict is appended to a hash-chained JSONL log; editing any record breaks the chain from that line on."),
    el("section", { class: "card" },
      el("div", { class: "form-row" }, el("label", {}, "Log ", picker),
        el("button", { type: "button", class: "primary", on: { click: verify } }, "Verify chain"),
        el("button", { type: "button", on: { click: tamper } }, "Tamper demo (on a copy)"),
        el("button", { type: "button", on: { click: () => download(`/api/audit-logs/${enc}/csv`, "audit.csv").catch((e) => ctx.showError(e.message)) } },
           "Export CSV")),
      result),
    el("section", { class: "card" },
      el("div", { class: "chips", role: "group", "aria-label": "Record filters" }, el("span", { class: "k" }, "Filter:"),
        ["CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED"].map((v) => chip("verdict", v, `${VERDICT_SYMBOL[v]} ${v}`)),
        chip("kind", "session", "sessions"), chip("kind", "flow", "flows")),
      el("div", { class: "toolbar" }, search, el("span", { class: "meta" }, `${records.length} of ${data.records.length} records`)),
      tableHost, pagerHost));
}
