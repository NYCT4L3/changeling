import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom_shim.mjs";
installDom();
const { LAYER_ORDER, layerGrid, checkList } = await import("../../crosslayer/gui/static/js/layers.js");

const ck = (name, layers, applicable, passed, detail = "d") => ({ check_name: name, layers, applicable, passed, detail, points: passed ? 0 : 40, severity: "critical" });
const flow = {
  ja4t: "64240_2-4-8-1-3_1460_7", ja4: "t13d1516h2_x_y", ja4q: null, ja4s: "t130200_1301_z", sni: "<img src=x onerror=1>",
  ja4h: null, ja4h2: null, http_host: null, user_agent: null, ja4x: null,
  identities: { tcp_identity: "linux", tls_identity: null, http_identity: null },
  bundle: { originator_ttls: [64, 64], cert_signature_algorithm: null, cert_public_key: null, dns_answers_for_sni: null },
  checks: [ck("sni_matches_host_header", ["tls", "http"], true, false, "sni x != host y"),
           ck("client_ttl_is_stable", ["tcp"], true, true),
           ck("sni_destination_matches_dns", ["tls", "dns"], false, false, "no DNS in capture")],
};
const rowOf = (grid, layer) => grid.querySelectorAll("tr").find((tr) => tr.getAttribute("data-layer") === layer);

test("order", () => assert.deepEqual(LAYER_ORDER, ["tcp", "tls", "server_tls", "http", "certificate", "dns"]));
test("layer not seen shows — and mark —; failed check marks both its layers !!", () => {
  const grid = layerGrid(flow, {});
  const http = rowOf(grid, "http");
  assert.match(http.textContent, /—/);
  assert.equal(rowOf(grid, "tls").querySelector(".mark").textContent, "!!");
  assert.equal(http.querySelector(".mark").textContent, "!!");
  assert.equal(rowOf(grid, "tcp").querySelector(".mark").textContent, "[ok]");
  assert.equal(rowOf(grid, "dns").querySelector(".mark").textContent, "—");
  assert.match(rowOf(grid, "tcp").textContent, /linux/);
  assert.match(rowOf(grid, "tls").textContent, /<img src=x onerror=1>/);       // literal text
  assert.equal(grid.querySelectorAll("img").length, 0);
});
test("checkList: failed, passed, then not judged with reason; why text shown", () => {
  const list = checkList(flow.checks, { sni_matches_host_header: "Why text." });
  const items = list.querySelectorAll("li");
  assert.equal(items.length, 3);
  assert.match(items[0].textContent, /!! sni_matches_host_header/);
  assert.match(items[0].textContent, /Why text\./);
  assert.match(items[0].textContent, /40/);
  assert.match(items[1].textContent, /\[ok\] client_ttl_is_stable/);
  assert.match(items[2].textContent, /— sni_destination_matches_dns.*not judged: no DNS in capture/);
});
