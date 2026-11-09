// DOM helpers. SAFETY: text always becomes text nodes; nothing here ever
// parses HTML (SNI, User-Agent and certificate fields are attacker-controlled).
// tests/test_gui_frontend.py fails the build if any static file uses an
// HTML-parsing or code-evaluating API (its FORBIDDEN list).

const SVG_NS = "http://www.w3.org/2000/svg";

export const VERDICTS = ["CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED"];
// Status is never carried by colour alone (spec section 2).
export const VERDICT_SYMBOL = { CONSISTENT: "[ok]", SUSPICIOUS: "!", FLAGGED: "!!", UNCERTAIN: "—" };
export const VERDICT_TONE = { CONSISTENT: "ok", SUSPICIOUS: "warn", FLAGGED: "bad", UNCERTAIN: "unk" };

function build(node, attrs, children) {
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "on") {
      for (const [type, fn] of Object.entries(value)) node.addEventListener(type, fn);
    } else {
      node.setAttribute(key, value === true ? "" : String(value));
    }
  }
  const add = (kid) => {
    if (kid === null || kid === undefined || kid === false) return;
    if (Array.isArray(kid)) { kid.forEach(add); return; }
    node.append(typeof kid === "object" ? kid : document.createTextNode(String(kid)));
  };
  children.forEach(add);
  return node;
}

export function el(tag, attrs = {}, ...children) {
  return build(document.createElement(tag), attrs, children);
}

export function svg(tag, attrs = {}, ...children) {
  return build(document.createElementNS(SVG_NS, tag), attrs, children);
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
  return node;
}

export function verdictBadge(verdict) {
  const symbol = VERDICT_SYMBOL[verdict] || "?";
  return el("span", { class: `badge v-${verdict}` }, `${symbol} ${verdict}`);
}

export function fmt(value, digits = 1) {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  if (typeof value !== "number") return String(value);
  return Number.isInteger(value) ? String(value) : value.toFixed(digits);
}

// "YYYY-MM-DD HH:MM:SS UTC" for an ISO time (any offset), "—" when missing/bad.
export function fmtTime(iso) {
  const t = iso ? Date.parse(iso) : NaN;
  if (!Number.isFinite(t)) return "—";
  return new Date(t).toISOString().slice(0, 19).replace("T", " ") + " UTC";
}
