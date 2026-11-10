import { test } from "node:test";
import assert from "node:assert/strict";
const { headline, metaLine } = await import("../../changeling/gui/static/js/headline.js");

const stats = (c, s, u, f) => ({ session_verdicts: { CONSISTENT: c, SUSPICIOUS: s, UNCERTAIN: u, FLAGGED: f } });

test("nothing judged", () => assert.equal(headline(stats(0, 0, 3, 0)), "No session had enough visible evidence to judge."));
test("all agree", () => assert.equal(headline(stats(5, 0, 2, 0)), "All 5 judged sessions agree across their layers."));
test("one agrees", () => assert.equal(headline(stats(1, 0, 0, 0)), "The one judged session agrees across its layers."));
test("some disagree", () => assert.equal(headline(stats(7, 6, 1, 6)), "12 of 19 judged sessions have layers that disagree."));
test("one disagrees", () => assert.equal(headline(stats(0, 0, 4, 1)), "The one judged session has layers that disagree."));
test("missing statistics is treated as nothing judged", () =>
  assert.equal(headline({}), "No session had enough visible evidence to judge."));

const view = (decrypted, tls, flows, source, summarySource) => ({
  statistics: { decryption: { decrypted, tls_flows: tls } }, flows: Array(flows).fill({}), source,
  summary_source: summarySource,
});
test("meta line with TLS", () => assert.equal(metaLine(view(2, 4, 7, "x.pcap", "llm")),
  "2/4 TLS flows decrypted · 7 flows · x.pcap · explanations: llm · rules decide, the LLM only explains"));
test("meta line without TLS or summary", () => assert.equal(metaLine(view(0, 0, 1, "demo", null)),
  "no TLS flows · 1 flow · demo · explanations: rules · rules decide, the LLM only explains"));

const none = (reasons, u = 0) => ({ session_verdicts: { CONSISTENT: 0, SUSPICIOUS: 0, UNCERTAIN: u, FLAGGED: 0 },
  unattributed_reasons: reasons });
test("no TLS: the headline says why", () =>
  assert.equal(headline(none({ not_tls: 1 })), "Nothing to judge: this capture has no TLS or QUIC traffic."));
test("mid-connection: the headline says why", () =>
  assert.equal(headline(none({ midstream: 2 })), "Nothing to judge: every flow began mid-connection."));
test("both reasons", () => assert.equal(headline(none({ not_tls: 1, midstream: 2 })),
  "Nothing to judge: no flow had a TLS or QUIC handshake from its start."));
test("UNCERTAIN sessions keep the old line", () =>
  assert.equal(headline(none({ midstream: 2 }, 1)), "No session had enough visible evidence to judge."));

test("an empty capture says so instead of 'not enough evidence'", () =>
  assert.equal(headline({ session_verdicts: { CONSISTENT: 0, SUSPICIOUS: 0, UNCERTAIN: 0, FLAGGED: 0 },
                          flow_verdicts: {}, unattributed_flows: 0, unattributed_reasons: {} }),
    "Nothing to judge: the capture holds no TCP or UDP flows."));
