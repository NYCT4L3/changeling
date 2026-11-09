"""Tests for explanation + report generation."""

import ast
from datetime import datetime, timezone
from pathlib import Path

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
    assert "## Evaluation" in text and "TP=11" in text
    assert text.index("FLAGGED") < text.index("CONSISTENT")  # worst first
    assert "No reference database is used" in text


def test_report_without_evaluation_omits_section_and_writes_file(tmp_path):
    out = write_report(tmp_path / "sub" / "r.md", _results("benign_chrome_http1"), now=NOW)
    assert out.exists() and "## Evaluation" not in out.read_text(encoding="utf-8")


def test_reporting_modules_never_import_reference():
    base = Path(__file__).resolve().parent.parent / "changeling" / "reporting"
    for path in base.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
            assert not any(m.startswith("changeling.reference") for m in mods)