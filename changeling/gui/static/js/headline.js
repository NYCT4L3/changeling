// Plain-language headline and meta line for the Overview (exact copy is
// pinned by tests/js/headline.test.mjs).

export function headline(stats) {
  const v = (stats && stats.session_verdicts) || {};
  const judged = (v.CONSISTENT || 0) + (v.SUSPICIOUS || 0) + (v.FLAGGED || 0);
  const alerts = (v.SUSPICIOUS || 0) + (v.FLAGGED || 0);
  if (judged === 0) {
    const r = (stats && stats.unattributed_reasons) || {};
    if (!(v.UNCERTAIN > 0) && (r.not_tls || r.midstream)) {
      if (r.not_tls && r.midstream) return "Nothing to judge: no flow had a TLS or QUIC handshake from its start.";
      return r.not_tls ? "Nothing to judge: this capture has no TLS or QUIC traffic."
                       : "Nothing to judge: every flow began mid-connection.";
    }
    // An empty capture (a live preview before any traffic, or a file with no
    // TCP/UDP at all) has nothing to weigh: "not enough evidence" would be wrong.
    if (!(v.UNCERTAIN > 0) && stats && stats.unattributed_flows === 0
        && Object.keys(stats.flow_verdicts || {}).length === 0) {
      return "Nothing to judge: the capture holds no TCP or UDP flows.";
    }
    return "No session had enough visible evidence to judge.";
  }
  if (alerts === 0) {
    return judged === 1 ? "The one judged session agrees across its layers."
                        : `All ${judged} judged sessions agree across their layers.`;
  }
  return judged === 1 ? "The one judged session has layers that disagree."
                      : `${alerts} of ${judged} judged sessions have layers that disagree.`;
}

export function metaLine(view) {
  const d = (view.statistics && view.statistics.decryption) || {};
  const tls = d.tls_flows ? `${d.decrypted}/${d.tls_flows} TLS flows decrypted` : "no TLS flows";
  const n = (view.flows || []).length;
  return [tls, `${n} flow${n === 1 ? "" : "s"}`, view.source || "unknown source",
          `explanations: ${view.summary_source || "rules"}`, "rules decide, the LLM only explains"].join(" · ");
}
