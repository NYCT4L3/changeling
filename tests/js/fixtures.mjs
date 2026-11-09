// A small RunView-shaped object shared by the screen tests.
const ck = (name, layers, applicable, passed, points = 0, detail = "d") =>
  ({ check_name: name, layers, applicable, passed, points, detail, severity: "critical", evidence: {} });

export function flowRow(id, o = {}) {
  return { flow_id: id, session_id: "s1", captured_at: "2026-11-06T03:30:00+00:00", protocol: "tcp",
    src_ip: "10.0.0.1", src_port: 50000, dst_ip: "1.1.1.1", dst_port: 443, sni: "a.example", http_host: null,
    user_agent: null, ja4t: "64240_2-4-8-1-3_1460_7", ja4: "t13d1516h2_x_y", ja4s: null, ja4q: null, ja4h: null,
    ja4h2: null, ja4x: null, decrypted: false, verdict: "CONSISTENT", score: 0, applicable: 3, passed: 3,
    failed_checks: [], mismatch_class: "None", checks: [ck("client_ttl_is_stable", ["tcp"], true, true)],
    bundle: { originator_ttls: [64] }, identities: { tcp_identity: "linux", tls_identity: null, http_identity: null }, ...o };
}

export function runView() {
  const bad = flowRow("f-bad", { session_id: "s-flag", verdict: "FLAGGED", score: 40, sni: "<img src=x onerror=alert(1)>",
    failed_checks: ["sni_matches_host_header"], mismatch_class: "TLS/HTTP", http_host: "evil.example",
    checks: [ck("sni_matches_host_header", ["tls", "http"], true, false, 40, "sni != host"),
             ck("sni_destination_matches_dns", ["tls", "dns"], false, false, 0, "no DNS in capture")] });
  const ok = flowRow("f-ok", { session_id: "s-ok" });
  const sus = flowRow("f-sus", { session_id: "s-sus", verdict: "SUSPICIOUS", score: 20 });
  const sub = { TLS: { points: 20, applicable: 1, passed: 0 }, TCP: { points: 0, applicable: 0, passed: 0 },
                HTTP: { points: 20, applicable: 1, passed: 0 }, Certificate: { points: 0, applicable: 0, passed: 0 },
                DNS: { points: 0, applicable: 0, passed: 0 }, Behavior: { points: 0, applicable: 0, passed: 0 } };
  return {
    run_id: null, created_at: null, source: "demo", keylog_used: false, scoring: { flagged_min_score: 40 }, summary: "",
    summary_source: "rules", stored: false, why_it_matters: { sni_matches_host_header: "The SNI and Host must agree." },
    flows: [ok, bad, sus],
    sessions: [
      { session_id: "s-ok", src_ip: "10.0.0.1", verdict: "CONSISTENT", score: 0, flow_ids: ["f-ok"], worst_flow_id: "f-ok",
        failed_checks: [], drift_events: [], session_checks: [], explanation: "fine", explanation_source: "rules", subscores: null },
      { session_id: "s-flag", src_ip: "10.0.0.2", verdict: "FLAGGED", score: 40, flow_ids: ["f-bad"], worst_flow_id: "f-bad",
        failed_checks: ["sni_matches_host_header"],
        drift_events: [{ flow_id: "f-bad", field: "ja4h2", baseline: "A", observed: "B" }],
        session_checks: [ck("certificates_not_minted_on_the_fly", ["certificate"], false, false, 0, "fewer than 3 leaves")],
        explanation: "The SNI said one thing.", explanation_source: "ollama", subscores: sub },
      { session_id: "s-sus", src_ip: "10.0.0.3", verdict: "SUSPICIOUS", score: 20, flow_ids: ["f-sus"], worst_flow_id: "f-sus",
        failed_checks: [], drift_events: [], session_checks: [], explanation: null, explanation_source: null, subscores: null },
    ],
    statistics: {},
  };
}

export function ctxFor(view, route, extra = {}) {
  const calls = { go: [] };
  return { calls, ctx: { view, runs: { current: null, runs: [] }, runId: "current", route, readOnly: false,
    go: (h) => calls.go.push(h), showError: (m) => { calls.error = m; }, refreshRuns: async () => {},
    viewRun: async (id) => { calls.viewRun = id; }, ...extra } };
}
