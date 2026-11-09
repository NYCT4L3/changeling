// The per-layer view of one flow (Sessions and Flows detail): what each layer
// showed, what OS it points to, and whether the checks on it passed. Text
// only via el(): SNI, UA and certificate fields are attacker-controlled.

import { el } from "./dom.js";

export const LAYER_ORDER = ["tcp", "tls", "server_tls", "http", "certificate", "dns"];
const LAYER_NAME = { tcp: "TCP", tls: "TLS", server_tls: "Server TLS", http: "HTTP", certificate: "Certificate", dns: "DNS" };

const join = (v) => (Array.isArray(v) ? (v.length ? v.join(", ") : null) : v);

function layerValues(flow) {
  const b = flow.bundle || {}, id = flow.identities || {};
  return {
    tcp: [["JA4T", flow.ja4t], ["TTLs", join(b.originator_ttls)], ["OS", id.tcp_identity]],
    tls: [["JA4", flow.ja4], ["JA4Q", flow.ja4q], ["SNI", flow.sni], ["OS", id.tls_identity]],
    server_tls: [["JA4S", flow.ja4s], ["version", b.server_selected_version], ["ALPN", b.alpn_selected]],
    http: [["JA4H", flow.ja4h], ["JA4H2", flow.ja4h2], ["Host", flow.http_host], ["User-Agent", flow.user_agent],
           ["OS", id.http_identity]],
    certificate: [["JA4X", flow.ja4x], ["CN", b.cert_subject_common_name], ["SAN", join(b.cert_san_dns_names)],
                  ["issuer", b.cert_issuer], ["signature", b.cert_signature_algorithm], ["key", b.cert_public_key]],
    dns: [["answers", join(b.dns_answers_for_sni)], ["any lookup", join(b.dns_addresses_for_name)]],
  };
}

// "!!" any failed check on the layer, "[ok]" all applicable passed, "—" none applicable.
export function layerMark(checks, layer) {
  const on = (checks || []).filter((c) => c.applicable && (c.layers || []).includes(layer));
  if (on.some((c) => !c.passed)) return "!!";
  return on.length ? "[ok]" : "—";
}

export function layerGrid(flow, whyMap) {
  const values = layerValues(flow);
  const body = el("tbody", {});
  for (const layer of LAYER_ORDER) {
    const seen = values[layer].filter(([, v]) => v !== null && v !== undefined && v !== "");
    const mark = layerMark(flow.checks, layer);
    body.append(el("tr", { "data-layer": layer, class: mark === "!!" ? "fail-row" : null },
      el("th", { scope: "row" }, LAYER_NAME[layer]),
      el("td", { class: "mono" }, seen.length
        ? seen.map(([k, v]) => el("div", {}, el("span", { class: "muted" }, `${k} `), String(v)))
        : "— (not seen)"),
      el("td", { class: `mark${mark === "!!" ? " bad" : mark === "[ok]" ? " ok" : ""}` }, mark)));
  }
  return el("table", { class: "layer-grid" },
    el("thead", {}, el("tr", {}, el("th", {}, "Layer"), el("th", {}, "What it showed"), el("th", {}, "Checks"))), body);
}

// Failed checks first (with points, layers, detail, why it matters), then
// passed, then inapplicable ones as "not judged: <reason>".
export function checkList(checks, whyMap) {
  const rank = (c) => (!c.applicable ? 2 : c.passed ? 1 : 0);
  const list = el("ul", { class: "checks" });
  for (const c of [...(checks || [])].sort((a, b) => rank(a) - rank(b))) {
    const layers = (c.layers || []).join(" + ");
    if (!c.applicable) {
      list.append(el("li", { class: "na" }, `— ${c.check_name} `, el("span", { class: "muted" }, `not judged: ${c.detail || "no data"}`)));
    } else if (c.passed) {
      list.append(el("li", { class: "ok" }, `[ok] ${c.check_name} `, el("span", { class: "muted" }, layers)));
    } else {
      list.append(el("li", { class: "fail" },
        el("div", {}, `!! ${c.check_name} `, el("span", { class: "muted" }, `${c.severity || ""} · ${c.points ?? 0} pts · ${layers}`)),
        el("div", { class: "mono" }, c.detail || ""),
        whyMap && whyMap[c.check_name] ? el("div", { class: "why" }, whyMap[c.check_name]) : null));
    }
  }
  return list;
}
