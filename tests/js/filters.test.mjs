import { test } from "node:test";
import assert from "node:assert/strict";
const { FILTER_KEYS, parseFilters, filtersToQuery, matchFlow, matchSession, applyFilters, chipCounts, paginate } =
  await import("../../changeling/gui/static/js/filters.js");

const check = (name, layers, applicable, passed) => ({ check_name: name, layers, applicable, passed });
const F = (o) => ({ flow_id: "f", src_ip: "10.0.0.1", dst_ip: "1.1.1.1", sni: "a.example", http_host: null,
  ja4: "t13d", ja4q: null, user_agent: null, verdict: "CONSISTENT", mismatch_class: "None", failed_checks: [],
  decrypted: false, checks: [], ...o });
const flows = [
  F({ flow_id: "a", verdict: "FLAGGED", mismatch_class: "TLS/HTTP", failed_checks: ["sni_matches_host_header"],
      checks: [check("sni_matches_host_header", ["tls", "http"], true, false)], decrypted: true }),
  F({ flow_id: "b", user_agent: "Mozilla <img src=x onerror=alert(1)>", sni: "B.Example" }),
  F({ flow_id: "c", verdict: null, mismatch_class: "None" }),
];

test("keys are fixed", () => assert.deepEqual(FILTER_KEYS, ["verdict", "mismatch", "layer", "check", "decrypted", "q"]));
test("parse ignores unknown keys and empty values; round-trips", () => {
  const f = parseFilters({ verdict: "FLAGGED", junk: "x", q: "", layer: "tls" });
  assert.deepEqual(f, { verdict: "FLAGGED", layer: "tls" });
  assert.deepEqual(parseFilters(Object.fromEntries(new URLSearchParams(filtersToQuery(f)))), f);
  assert.equal(filtersToQuery({}), "");
});
test("each key filters flows", () => {
  const ids = (f) => applyFilters(flows, (x) => matchFlow(x, f)).map((x) => x.flow_id);
  assert.deepEqual(ids({ verdict: "FLAGGED" }), ["a"]);
  assert.deepEqual(ids({ mismatch: "TLS/HTTP" }), ["a"]);
  assert.deepEqual(ids({ layer: "http" }), ["a"]);
  assert.deepEqual(ids({ check: "sni_matches_host_header" }), ["a"]);
  assert.deepEqual(ids({ decrypted: "1" }), ["a"]);
  assert.deepEqual(ids({ decrypted: "0" }), ["b", "c"]);
  assert.deepEqual(ids({ q: "ONERROR" }), ["b"]);
  assert.deepEqual(ids({ q: "b.example" }), ["b"]);
  assert.deepEqual(ids({}), ["a", "b", "c"]);
});
test("sessions match on their own verdict/checks, else any flow", () => {
  const byId = Object.fromEntries(flows.map((f) => [f.flow_id, f]));
  const s1 = { session_id: "s1", verdict: "FLAGGED", failed_checks: ["sni_matches_host_header"], flow_ids: ["a"],
               session_checks: [] };
  const s2 = { session_id: "s2", verdict: "SUSPICIOUS", failed_checks: [], flow_ids: ["b"],
               session_checks: [check("certificates_not_minted_on_the_fly", ["certificate"], true, false)] };
  assert.ok(matchSession(s1, { verdict: "FLAGGED" }, byId) && !matchSession(s2, { verdict: "FLAGGED" }, byId));
  assert.ok(matchSession(s2, { check: "certificates_not_minted_on_the_fly" }, byId));
  assert.ok(matchSession(s1, { mismatch: "TLS/HTTP" }, byId) && !matchSession(s2, { mismatch: "TLS/HTTP" }, byId));
  assert.ok(matchSession(s2, { q: "onerror" }, byId));
});
test("chip counts over all rows, most first", () => {
  assert.deepEqual(chipCounts(flows, "verdict"), [{ value: "CONSISTENT", n: 1 }, { value: "FLAGGED", n: 1 }]);
  assert.deepEqual(chipCounts(flows, "decrypted"), [{ value: "0", n: 2 }, { value: "1", n: 1 }]);
  assert.deepEqual(chipCounts(flows, "layer"), [{ value: "http", n: 1 }, { value: "tls", n: 1 }]);
});
test("paginate 5000 rows at 2000", () => {
  const rows = Array.from({ length: 5000 }, (_, i) => i);
  const p = paginate(rows, 3);
  assert.equal(p.pages, 3); assert.equal(p.total, 5000); assert.equal(p.rows.length, 1000); assert.equal(p.rows[0], 4000);
  assert.equal(paginate(rows, 99).page, 3);
  assert.deepEqual(paginate([], 1), { rows: [], page: 1, pages: 1, total: 0 });
});
