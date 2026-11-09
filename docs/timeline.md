# 11-Week Build Timeline

Maps the folder structure to a week-by-week schedule. Each week's deliverable
should be independently testable — don't move on with a module still failing
its own test file.

| Week | Focus | Modules | Deliverable |
|---|---|---|---|
| 1 | Setup + Capture | `capture/`, `packet_analysis/`, `models/flow.py` | Live capture + pcap loading produce correctly-formed `Flow` objects; `tests/test_capture.py`, `tests/test_packet_analysis.py` passing |
| 2 | Core fingerprinting I | `fingerprinting/tls_fingerprint.py`, `tcp_fingerprint.py` | JA4 + JA4T + JA4S extraction working against real captured traffic; legacy SSL/TLS flag working |
| 3 | Core fingerprinting II | `fingerprinting/http_fingerprint.py`, `https_analysis.py`, `quic_fingerprint.py` | JA4H, JA4H2, JA4Q extraction working; transport-type detection (TCP vs QUIC) routing correctly |
| 4 | Certificates + cross-layer bundling | `certificate/`, `fingerprinting/cross_layer.py` | JA4X working; `extract_all_fingerprints()` returns the correct applicable set per flow (skips JA4T on QUIC, etc.) |
| 5 | **Core detection path** | `detection/consistency.py`, `scoring.py`, `spoofing_detector.py` | Database-free verdict generation working end-to-end on a single flow; the four-state verdict (incl. UNCERTAIN) demonstrable with the reference table absent entirely — this is your architectural centerpiece, budget real time here |
| 6 | Shared-IP handling + session grouping | `shared_ip/`, `session/session_correlator.py` | Flows correctly grouped into sessions without relying on IP alone; NAT/shared-IP test scenarios passing |
| 7 | Session scoring + optional enrichment | `session/session_scoring.py`, `detection/reference_enrichment.py`, `reference/refresh.py` | Session-level verdict upgrade/downgrade logic working; enrichment proven not to alter core verdicts (`test_reference_enrichment.py`); refresh mechanism populating the table from your own captured known-good traffic |
| 8 | Data pipeline | `audit_logging/`, `dataset/` | Every analyzed flow/session logged to CSV; start capturing your labeled test corpus now — normal Chrome/Firefox, `curl-impersonate`, different OS, shared-IP scenarios, expired/mismatched certs (Section 23 list) |
| 9 | Evaluation | `evaluation/` | Accuracy/precision/recall/F1/confusion matrix computed against your labeled corpus — this is where you get your first real (not guessed) accuracy numbers |
| 10 | Reporting + explanation | `reporting/`, `explanation/` | Graphs, final report generation, LLM explanation layer producing readable verdict rationale |
| 11 | Testing, tuning, polish | `tests/` (all), `config_manager/`, threshold tuning | Full Section 23 test scenario suite passing; thresholds/weights tuned against real accuracy numbers, not placeholders; demo prep |

## Notes

- Weeks 1-4 build the pieces; **week 5 is where the actual novel contribution comes
  together** — don't let it slip, everything after depends on the core verdict
  logic being solid.
- Week 8 onward needs real traffic data. Start collecting opportunistically from
  week 5 (e.g. capture your own browser traffic while testing the core path) so
  you're not starting data collection cold in week 8.
- The `null` placeholders in `config/config.yaml` (thresholds, weights) get real
  values during week 5 (initial pass) and week 11 (tuned against evaluation
  results) — don't hardcode guessed numbers before then.
