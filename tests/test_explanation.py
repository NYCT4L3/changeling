"""Tests for explanation + report generation."""

import ast
from datetime import datetime, timezone
from pathlib import Path

import pytest

from changeling.dataset.scenarios import build_scenarios
from changeling.detection.session_grouping import group_into_sessions
from changeling.detection.session_scoring import analyze_session
from changeling.evaluation.metrics import evaluate
from changeling.reporting.explanation import explain_session
from changeling.reporting.report import render_report, write_report

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


def _results(*scenario_ids):
    out = []
    for s in build_scenarios():
        if not scenario_ids or s.scenario_id in scenario_ids:
            out += [analyze_session(x) for x in group_into_sessions(list(s.bundles))]
    return out


def test_clean_session_has_no_reasons():
    ex = explain_session(_results("benign_chrome_http1")[0])
    assert ex.verdict == "CONSISTENT" and ex.reasons == ()
    assert "agrees" in ex.headline


def test_failed_check_becomes_a_reason_with_observed_detail():
    ex = explain_session(_results("spoof_sni_host_mismatch")[0])
    assert ex.verdict == "FLAGGED"
    assert [r.source for r in ex.reasons] == ["sni_matches_host_header"]
    assert "other.example" in ex.reasons[0].observed
    assert "TLS handshake" in ex.reasons[0].why


def test_drift_becomes_a_reason():
    ex = explain_session(_results("spoof_ua_drift")[0])
    assert any(r.source == "drift:user_agent" for r in ex.reasons)
    assert "mid-session" in ex.to_text()


def test_every_failed_check_has_a_reason():
    for result in _results():
        ex = explain_session(result)
        failed = [c for c in result.score.failed_checks if not c.startswith("drift:")]
        assert {r.source for r in ex.reasons if not r.source.startswith("drift:")} >= set(failed)


def test_report_contains_counts_sessions_and_evaluation():
    results = _results()
    text = render_report(results, evaluate(build_scenarios()), now=NOW)
    assert f"Sessions analysed: {len(results)}" in text
    assert "## Evaluation" in text and "TP=12" in text
    assert text.index("FLAGGED") < text.index("CONSISTENT")  # worst first
    assert "No reference database is used" in text


def test_report_without_evaluation_omits_section_and_writes_file(tmp_path):
    out = write_report(tmp_path / "sub" / "r.md", _results("benign_chrome_http1"), now=NOW)
    assert out.exists() and "## Evaluation" not in out.read_text(encoding="utf-8")


def test_reporting_modules_never_import_reference():
    base = Path(__file__).resolve().parent.parent / "changeling" / "reporting"
    from tests.import_scan import imports_any

    for path in base.glob("*.py"):
        assert not imports_any(path, ["changeling.reference"]), path.name

# ---- report header: application name, source, capture period; unattributed reasons ----

def _report_stats(**overrides):
    stats = {"decryption": {"decrypted": 0, "tls_flows": 0, "percent": None},
             "score": {"mean": None, "median": None, "max": None}, "alert_rate": None,
             "unattributed_flows": 0, "unattributed_reasons": {}, "mismatch_distribution": {},
             "fingerprints": {"distinct_ja4": 0, "distinct_ja4q": 0, "distinct_ja4t": 0, "distinct_ja4h2": 0,
                              "seen_before": None, "top_client_hellos": []}}
    stats.update(overrides)
    return stats


def _report_view(source=None, **stats):
    from types import SimpleNamespace

    return SimpleNamespace(source=source, statistics=_report_stats(**stats))


def test_report_title_carries_the_application_name():
    from changeling.paths import DISPLAY_NAME

    assert render_report([], now=NOW).splitlines()[0] == f"# {DISPLAY_NAME} Cross-Layer Fingerprint Impersonation Report"


def test_report_names_its_source_and_the_capture_period():
    bundles = [b for s in build_scenarios()[:3] for b in s.bundles]
    times = sorted(b.captured_at for b in bundles)
    text = render_report([], now=NOW, bundles=bundles, view=_report_view(source="live wlo1 20261110T093809Z"))
    assert "- Source: live wlo1 20261110T093809Z" in text
    assert f"- Flows began between {times[0].isoformat()} and {times[-1].isoformat()}" in text
    # no source known (a bare render): no empty line about it
    assert "Source:" not in render_report([], now=NOW, bundles=bundles, view=_report_view())


def test_report_source_cannot_break_out_of_its_line():
    text = render_report([], now=NOW, view=_report_view(source="evil\n# Injected heading"))
    assert "\n# Injected heading" not in text and "- Source: evil # Injected heading" in text


@pytest.mark.parametrize("reasons, expected", [
    ({"not_tls": 300, "midstream": 23}, "323 (300 no TLS or QUIC handshake, 23 began mid-connection)"),
    ({"not_tls": 323}, "323 (no TLS or QUIC handshake)"),
    ({"midstream": 323}, "323 (began mid-connection)"),
    ({}, "323"),
])
def test_report_says_why_flows_were_not_judged(reasons, expected):
    text = render_report([], now=NOW, view=_report_view(unattributed_flows=323, unattributed_reasons=reasons))
    assert f"- Unattributed flows (not judged): {expected}\n" in text


def test_report_names_the_root_store():
    """Two machines with different root lists can disagree about one
    capture; the report says which list this run used."""
    from changeling.models.flow_fingerprint import FlowFingerprint

    judged = FlowFingerprint("f1", "tcp", NOW, cert_chain_status="trusted", root_store_version="2026.07.22")
    plain = FlowFingerprint("f2", "tcp", NOW)
    text = render_report([], now=NOW, bundles=[plain, judged], view=_report_view(source="capture.pcap"))
    lines = text.splitlines()
    assert "- Root store: certifi 2026.07.22" in lines
    assert lines.index("- Root store: certifi 2026.07.22") == lines.index("- Source: capture.pcap") + 1
    assert "Root store" not in render_report([], now=NOW, bundles=[plain])
    other = FlowFingerprint("f3", "tcp", NOW, cert_chain_status="incomplete", root_store_version="2025.01.31")
    assert "- Root store: certifi 2025.01.31, 2026.07.22" in render_report([], now=NOW, bundles=[judged, other])


def test_new_chain_scenarios_are_in_the_demo():
    from changeling.dataset.scenarios import build_scenarios

    by_id = {s.scenario_id: s for s in build_scenarios()}
    assert len(by_id) == 21
    spoof, benign = by_id["spoof_interception_unknown_root"], by_id["benign_trusted_chain"]
    assert (spoof.category, spoof.expected_verdict) == ("spoofed", "SUSPICIOUS")
    assert (benign.category, benign.expected_verdict) == ("benign", "CONSISTENT")
    assert spoof.bundles[0].cert_chain_status == "unknown_root"
    assert benign.bundles[0].cert_chain_status == "trusted"
