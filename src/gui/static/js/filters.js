// Filter / search / paginate over RunView rows. Pure (no DOM, no fetch), so
// every screen shares one tested policy (spec 4.5). Filters and charts always
// use ALL rows; only the table is paginated.

export const FILTER_KEYS = ["verdict", "mismatch", "layer", "check", "decrypted", "q"];
export const PAGE_SIZE = 2000;
const TEXT_FIELDS = ["src_ip", "dst_ip", "sni", "http_host", "ja4", "ja4q", "user_agent"];

// {key: value} from a route query; unknown keys and empty values dropped.
export function parseFilters(query) {
  const out = {};
  for (const key of FILTER_KEYS) {
    const value = query && query[key];
    if (typeof value === "string" && value !== "") out[key] = value;
  }
  return out;
}

export function filtersToQuery(filters) {
  const q = new URLSearchParams();
  for (const key of FILTER_KEYS) if (filters[key]) q.set(key, filters[key]);
  return q.toString();
}

const failedRows = (checks) => (checks || []).filter((c) => c.applicable && !c.passed);
const hasText = (row, needle) =>
  TEXT_FIELDS.some((k) => typeof row[k] === "string" && row[k].toLowerCase().includes(needle));

export function matchFlow(flow, f) {
  if (f.verdict && flow.verdict !== f.verdict) return false;
  if (f.mismatch && flow.mismatch_class !== f.mismatch) return false;
  if (f.layer && !failedRows(flow.checks).some((c) => (c.layers || []).includes(f.layer))) return false;
  if (f.check && !(flow.failed_checks || []).includes(f.check)) return false;
  if (f.decrypted && (flow.decrypted ? "1" : "0") !== f.decrypted) return false;
  if (f.q && !hasText(flow, f.q.toLowerCase())) return false;
  return true;
}

// A session matches on its own verdict and failed checks (session checks
// included); flow-level keys match when ANY of its flows matches them.
export function matchSession(session, f, flowsById) {
  if (f.verdict && session.verdict !== f.verdict) return false;
  if (f.check && !(session.failed_checks || []).includes(f.check)
      && !failedRows(session.session_checks).some((c) => c.check_name === f.check)) return false;
  const rest = { ...f };
  delete rest.verdict;
  delete rest.check;
  if (Object.keys(rest).length === 0) return true;
  if (rest.layer && failedRows(session.session_checks).some((c) => (c.layers || []).includes(rest.layer))) {
    delete rest.layer;
    if (Object.keys(rest).length === 0) return true;
  }
  return (session.flow_ids || []).some((id) => flowsById[id] && matchFlow(flowsById[id], rest));
}

export function applyFilters(rows, predicate) {
  return rows.filter(predicate);
}

// Chip values with their counts over all rows, most first (ties by value).
export function chipCounts(flows, key) {
  const counts = new Map();
  const add = (v) => { if (v !== null && v !== undefined && v !== "") counts.set(v, (counts.get(v) || 0) + 1); };
  for (const flow of flows) {
    if (key === "verdict") add(flow.verdict);
    else if (key === "mismatch") add(flow.verdict ? flow.mismatch_class : null);
    else if (key === "decrypted") add(flow.decrypted ? "1" : "0");
    else if (key === "check") (flow.failed_checks || []).forEach(add);
    else if (key === "layer") new Set(failedRows(flow.checks).flatMap((c) => c.layers || [])).forEach(add);
  }
  return [...counts].map(([value, n]) => ({ value, n }))
    .sort((a, b) => b.n - a.n || String(a.value).localeCompare(String(b.value)));
}

// One page (1-based, clamped) of `size` rows.
export function paginate(rows, page = 1, size = PAGE_SIZE) {
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const p = Math.min(Math.max(1, Number(page) || 1), pages);
  return { rows: rows.slice((p - 1) * size, p * size), page: p, pages, total: rows.length };
}
