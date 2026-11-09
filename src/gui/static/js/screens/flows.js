// Flows: filter chips + search over ALL flows, a paginated table, CSV export
// of exactly what is filtered, and one flow's full record + every check.

import { el, fmt, fmtTime, verdictBadge, VERDICT_SYMBOL } from "../dom.js";
import { applyFilters, chipCounts, matchFlow, paginate, parseFilters } from "../filters.js";
import { checkList, layerGrid } from "../layers.js";
import { downloadPost } from "../api.js";
import { activeChips, chipGroup, hrefWith, noRunCard, pager } from "../widgets.js";

const COLUMNS = ["time", "source", "destination", "SNI", "JA4", "verdict", "mismatch", "score"];
const endpoint = (ip, port) => (port === null || port === undefined ? ip || "—" : `${ip || "—"}:${port}`);

function verdictCell(f) {
  return f.verdict ? `${VERDICT_SYMBOL[f.verdict]} ${f.verdict}` : "— not judged";
}

function bundleList(bundle) {
  const dl = el("dl", { class: "stats" });
  for (const key of Object.keys(bundle || {}).sort()) {
    const v = bundle[key];
    dl.append(el("dt", {}, key),
              el("dd", {}, v === null || v === undefined ? "—" : typeof v === "object" ? JSON.stringify(v) : String(v)));
  }
  return dl;
}

function detail(f, why) {
  return el("section", { class: "card detail" },
    el("div", {}, f.verdict ? verdictBadge(f.verdict) : el("span", { class: "badge v-UNCERTAIN" }, "— not judged (no session)"),
       " ", el("span", { class: "mono" }, f.flow_id)),
    el("p", { class: "meta" }, `${fmtTime(f.captured_at)} · ${f.protocol} · ${endpoint(f.src_ip, f.src_port)} → ` +
      `${endpoint(f.dst_ip, f.dst_port)} · score ${fmt(f.score)} · ${f.decrypted ? "decrypted" : "not decrypted"}`),
    f.session_id ? el("p", {}, el("a", { href: `#/sessions/${encodeURIComponent(f.session_id)}` }, `Session ${f.session_id}`)) : null,
    el("h2", {}, "Layers"), layerGrid(f, why),
    el("h2", {}, `Checks (${f.applicable} applicable, ${f.passed} passed)`),
    f.checks.length ? checkList(f.checks, why) : el("p", { class: "muted" }, "— no checks ran (flow not attributed to a session)"),
    el("h2", {}, "Full fingerprint record"), bundleList(f.bundle));
}

export function render(root, ctx) {
  const view = ctx.view;
  if (!view) { root.append(noRunCard(ctx)); return; }
  const filters = parseFilters(ctx.route.query);
  const base = "#/flows";
  const all = view.flows || [];
  let search = filters.q || "";
  let page = Number(ctx.route.query.page) || 1;     // kept in the URL so a row click doesn't reset it
  let shown = [];
  const selectedId = ctx.route.param;
  let box = null;
  // The search box's text right now (also while the debounce hasn't applied it yet).
  const liveFilters = () => {
    const text = box ? String(box.value ?? "").trim() : search;
    const f = { ...filters };
    if (text) f.q = text; else delete f.q;
    return f;
  };
  const qs = () => {
    const h = hrefWith("", liveFilters());
    if (page <= 1) return h;
    return h ? `${h}&page=${page}` : `?page=${page}`;
  };

  const count = el("p", { class: "meta" });
  const tableHost = el("div", { class: "table-wrap" });
  const pagerHost = el("div", {});

  function draw() {
    const f = { ...filters };
    if (search) f.q = search; else delete f.q;
    shown = applyFilters(all, (x) => matchFlow(x, f));
    const p = paginate(shown, page);
    page = p.page;
    count.textContent = `${shown.length} of ${all.length} flows`;
    const body = el("tbody", {}, p.rows.map((row) => el("tr", {
      "aria-selected": row.flow_id === selectedId ? "true" : null, class: row.verdict === "FLAGGED" ? "fail-row" : null,
      tabindex: "0", on: { click: () => ctx.go(`${base}/${encodeURIComponent(row.flow_id)}${qs()}`),
                           keydown: (e) => { if (e.key === "Enter") ctx.go(`${base}/${encodeURIComponent(row.flow_id)}${qs()}`); } } },
      el("td", {}, fmtTime(row.captured_at)), el("td", {}, endpoint(row.src_ip, row.src_port)),
      el("td", {}, endpoint(row.dst_ip, row.dst_port)), el("td", {}, row.sni || "—"), el("td", {}, row.ja4 || row.ja4q || "—"),
      el("td", {}, verdictCell(row)), el("td", {}, row.verdict ? row.mismatch_class : "—"), el("td", {}, fmt(row.score)))));
    tableHost.replaceChildren(el("table", { class: "data" },
      el("thead", {}, el("tr", {}, COLUMNS.map((c) => el("th", { scope: "col" }, c)))), body));
    pagerHost.replaceChildren(...[pager(p, (n) => { page = n; draw(); })].filter(Boolean));
    if (!shown.length) tableHost.append(el("p", { class: "muted" }, all.length ? "No flows match these filters." : "No flows in this run."));
  }

  let timer = null;
  box = el("input", { type: "search", placeholder: "Search IP, SNI, JA4, User-Agent", "aria-label": "Search flows",
                            value: search });
  box.value = search;
  box.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      search = box.value.trim();
      page = 1;
      draw();
      if (globalThis.history && history.replaceState) history.replaceState(null, "", `${base}${selectedId ? "/" + encodeURIComponent(selectedId) : ""}${qs()}`);
    }, 150);
  });
  const exportBtn = el("button", { type: "button", on: { click: () =>
    downloadPost(`/api/runs/${ctx.runId}/csv?kind=flows`, { flow_ids: shown.map((f) => f.flow_id) }, "flows.csv")
      .catch((e) => ctx.showError(e.message)) } }, "Export CSV (filtered)");

  const verdictName = (v) => `${VERDICT_SYMBOL[v]} ${v}`;
  draw();
  const selected = selectedId ? all.find((f) => f.flow_id === selectedId) : null;
  root.append(...[
    el("h1", { class: "headline" }, "Flows"),
    chipGroup("Verdict", "verdict", chipCounts(all, "verdict"), liveFilters, base, ctx.go, verdictName),
    chipGroup("Mismatch", "mismatch", chipCounts(all, "mismatch"), liveFilters, base, ctx.go),
    chipGroup("Layer", "layer", chipCounts(all, "layer"), liveFilters, base, ctx.go),
    chipGroup("Failed check", "check", chipCounts(all, "check"), liveFilters, base, ctx.go),
    chipGroup("Decrypted", "decrypted", chipCounts(all, "decrypted"), liveFilters, base, ctx.go, (v) => (v === "1" ? "yes" : "no")),
    activeChips(filters, base, ctx.go),
    el("div", { class: "toolbar" }, box, exportBtn, count),
    // The selected flow's detail sits above a full-width table (side by side squeezes the table).
    selectedId ? (selected ? detail(selected, view.why_it_matters || {})
                           : el("section", { class: "card detail" }, el("p", {}, `No flow ${selectedId} in this run.`))) : null,
    tableHost, pagerHost,
  ].filter(Boolean));
}
