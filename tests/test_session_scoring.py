"""Tests for session_scoring.analyze_session(): worst-flow inheritance + drift escalation."""

import datetime

from changeling.detection.session_grouping import group_into_sessions
from changeling.detection.session_scoring import DRIFT_EVENT_WEIGHT, analyze_session
from changeling.models.flow_fingerprint import FlowFingerprint

BASE = datetime.datetime(2026, 1, 1, 12, 0, 0)


def _bundle(flow_id, offset=0, **overrides):
    defaults = dict(
        flow_id=flow_id, protocol="tcp", captured_at=BASE + datetime.timedelta(seconds=offset),
        src_ip="203.0.113.5", ja4t="64240_2-1-3-1-1-4_1460_8", ja4="t13d1516h2",
        # clean, fully consistent HTTP/1.1 flow: 3 applicable checks, all pass
        sni="example.com", http_host_header="example.com", alpn_selected="http/1.1",
        http_version_family="http1", user_agent="Mozilla/5.0 Chrome/120.0", ja4h="ge11cn020000_aaaaaaaaaaaa",
    )
    defaults.update(overrides)
    return FlowFingerprint(**defaults)


def _session(*bundles):
    sessions = group_into_sessions(list(bundles))
    assert len(sessions) == 1
    return sessions[0]


def test_clean_session_is_consistent():
    result = analyze_session(_session(_bundle("f1"), _bundle("f2", 10)))
    assert result.verdict == "CONSISTENT"
    assert result.score.score == 0
    assert result.drift_events == []


def test_session_inherits_worst_flow_instead_of_averaging():
    bad = _bundle("f2", 10, http_host_header="evil.example")  # SNI/Host mismatch, critical
    result = analyze_session(_session(_bundle("f1"), bad, _bundle("f3", 20), _bundle("f4", 30)))
    assert result.verdict == "FLAGGED"
    assert "sni_matches_host_header" in result.score.failed_checks


def test_drift_alone_makes_a_clean_session_suspicious():
    drifting = _bundle("f2", 10, user_agent="curl/8.4.0")
    result = analyze_session(_session(_bundle("f1"), drifting))
    assert len(result.drift_events) == 1
    assert result.score.score == DRIFT_EVENT_WEIGHT
    assert result.verdict == "SUSPICIOUS"
    assert "drift:user_agent" in result.score.failed_checks


def test_two_drift_events_reach_flagged():
    drifting = _bundle("f2", 10, user_agent="curl/8.4.0", ja4h2="h2_03_bbbbbbbbbbbb")
    result = analyze_session(_session(_bundle("f1", ja4h2="h2_04_aaaaaaaaaaaa"), drifting))
    assert len(result.drift_events) == 2
    assert result.verdict == "FLAGGED"  # 2 x 20 = 40


def test_thin_session_without_drift_stays_uncertain():
    thin = dict(sni=None, http_host_header=None, alpn_selected=None, http_version_family="unknown", user_agent=None, ja4h=None)
    result = analyze_session(_session(_bundle("f1", **thin), _bundle("f2", 10, **thin)))
    assert result.verdict == "UNCERTAIN"


def test_summary_mentions_session_verdict_and_drift():
    result = analyze_session(_session(_bundle("f1"), _bundle("f2", 10, user_agent="curl/8.4.0")))
    text = result.summary()
    assert result.session_id in text and "SUSPICIOUS" in text and "drift:user_agent" in text

def test_thin_failing_flow_cannot_flag_a_session_on_borrowed_evidence():
    # f1 has only ONE applicable check (SNI vs Host) and fails it -> UNCERTAIN alone.
    thin_bad = _bundle("f1", http_host_header="evil.example", alpn_selected=None,
                       http_version_family="unknown", user_agent=None, ja4h=None)
    result = analyze_session(_session(thin_bad, _bundle("f2", 10)))
    assert [j.verdict for j in result.flow_judgements] == ["UNCERTAIN", "CONSISTENT"]
    assert result.verdict == "CONSISTENT"


# ---- GUI M1: record-only score parts ----------------------------------------

def test_session_records_score_parts():
    from changeling.dataset.scenarios import build_scenarios

    for scenario in build_scenarios():
        for session in group_into_sessions(list(scenario.bundles)):
            result = analyze_session(session)
            ids = [j.flow_id for j in result.flow_judgements]
            assert result.worst_flow_id in ids
            worst = next(j for j in result.flow_judgements if j.flow_id == result.worst_flow_id)
            total = worst.score.score + result.drift_points + result.session_check_points
            assert abs(total - result.score.score) < 0.01, scenario.scenario_id


def test_session_without_drift_has_zero_drift_points():
    result = analyze_session(_session(_bundle("solo")))
    assert result.drift_points == 0
    assert result.session_check_points == 0


def test_verdicts_unchanged_by_record_fields():
    from changeling.dataset.scenarios import build_scenarios
    from changeling.evaluation.metrics import evaluate

    report = evaluate(build_scenarios())
    assert (report.tp, report.tn, report.fp, report.fn) == (12, 8, 0, 0)


# ---- GUI M4: behavior_weight -------------------------------------------------

def test_behavior_weight_scales_drift_and_session_checks():
    from changeling.detection.scoring import ScoringConfig
    from tests.test_session_checks import _mitm_session

    half = ScoringConfig(behavior_weight=0.5)
    drifting = _bundle("f2", 10, user_agent="curl/8.4.0", ja4h2="h2_03_bbbbbbbbbbbb")
    result = analyze_session(_session(_bundle("f1", ja4h2="h2_04_aaaaaaaaaaaa"), drifting), half)
    assert result.drift_points == 20                      # 2 events x 20 x 0.5
    assert result.score.contributions["drift:user_agent"] == 10
    worst = next(j for j in result.flow_judgements if j.flow_id == result.worst_flow_id)
    assert result.score.score == worst.score.score + 20

    minted = analyze_session(_mitm_session(), half)
    assert minted.session_check_points == 10              # moderate 20 x 0.5
    assert minted.score.contributions["certificates_not_minted_on_the_fly"] == 10


# Audit-log sha256 of today's scoring (before behavior_weight existed), demo
# scenarios and FoxIO chrome-cloudflare, at a fixed `now`. behavior_weight=1.0
# must reproduce these bytes exactly.
GOLDEN_AUDIT = {
    "demo": "bf97628b47e77bded39034ae81b40df0d1d6d13ab6196879f44aec72b4a8024d",
    "fox": "494af2f0a374cee7c53d435f14e11f6e95f5154736bff57f692cbb108170a4a8",
}


def test_behavior_weight_one_is_byte_identical(tmp_path):
    import hashlib

    from changeling.capture.flow_manager import create_flows
    from changeling.capture.traffic_capture import load_pcap
    from changeling.dataset.scenarios import build_scenarios
    from changeling.detection.scoring import ScoringConfig
    from changeling.fingerprinting.bundle import build_flow_fingerprints
    from changeling.fingerprinting.tls_decrypt import embedded_keylog
    from changeling.pipeline import run_pipeline

    now = datetime.datetime(2026, 11, 5, 12, 0, tzinfo=datetime.timezone.utc)
    pcap = "tests/data/foxio_ja4/pcap/chrome-cloudflare-quic-with-secrets.pcapng"
    inputs = {
        # The two chain-validation scenarios were added later; leaving them out
        # keeps the ORIGINAL golden bytes, which also proves that adding the
        # check certificate_chains_to_trusted_root changed no existing record.
        "demo": [b for s in build_scenarios() for b in s.bundles
                 if s.scenario_id not in ("spoof_interception_unknown_root", "benign_trusted_chain")],
        "fox": build_flow_fingerprints(list(create_flows(load_pcap(pcap)).values()), embedded_keylog(pcap)),
    }
    for name, bundles in inputs.items():
        audit = tmp_path / f"{name}.jsonl"
        run_pipeline(bundles, audit_path=audit, now=now, scoring=ScoringConfig(behavior_weight=1.0))
        assert hashlib.sha256(audit.read_bytes()).hexdigest() == GOLDEN_AUDIT[name], name
