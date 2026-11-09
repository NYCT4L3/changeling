"""End-to-end pipeline tests: dataset in, verdicts + audit log + report out."""

import ast
from pathlib import Path
from unittest import mock

from crosslayer.dataset.scenarios import build_scenarios
from crosslayer.detection.audit_log import read_log, verify_log
from crosslayer.evaluation.metrics import evaluate
from crosslayer.pipeline import run_pipeline, run_pipeline_from_flows


def _all_bundles():
    return [b for s in build_scenarios() for b in s.bundles]


def test_runs_whole_dataset_and_counts_verdicts():
    out = run_pipeline(_all_bundles())
    # the dataset's bundles share one src_ip, so sessions merge by (ip, JA4T, JA4); just check coherence
    assert len(out.results) == len(out.explanations) >= 1
    assert sum(out.verdict_counts().values()) == len(out.results)
    assert "# Cross-Layer Fingerprint Impersonation Report" in out.report_text


def test_scenario_by_scenario_matches_expected_verdicts():
    for s in build_scenarios():
        out = run_pipeline(list(s.bundles))
        assert {r.verdict for r in out.results} == {s.expected_verdict}, s.scenario_id


def test_writes_audit_log_and_report_files(tmp_path):
    audit, report = tmp_path / "audit.jsonl", tmp_path / "out" / "report.md"
    scenarios = build_scenarios()
    out = run_pipeline(list(scenarios[4].bundles), audit_path=audit, report_path=report, evaluation=evaluate(scenarios))
    assert verify_log(audit) == (True, None)
    assert len(read_log(audit)) == len(out.results)
    assert report.exists() and "## Evaluation" in report.read_text(encoding="utf-8")
    assert out.audit_path == audit and out.report_path == report


def test_empty_input_is_handled():
    out = run_pipeline([])
    assert out.results == [] and out.verdict_counts() == {}
    assert "Sessions analysed: 0" in out.report_text


def test_from_flows_uses_the_bundler():
    scenario = build_scenarios()[0]
    with mock.patch("crosslayer.fingerprinting.bundle.build_flow_fingerprint", side_effect=list(scenario.bundles)) as bundler:
        out = run_pipeline_from_flows(["flowA", "flowB"])
    assert bundler.call_count == 2
    assert out.results[0].verdict == "CONSISTENT"


def test_pipeline_never_imports_reference():
    path = Path(__file__).resolve().parent.parent / "crosslayer" / "pipeline.py"
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
        assert not any(m.startswith("crosslayer.reference") for m in mods)

# ---- GUI M1: progress callback + stored summary ------------------------------

def _fixed_now():
    import datetime
    return datetime.datetime(2026, 11, 5, 12, 0, tzinfo=datetime.timezone.utc)


def test_progress_reports_stages_in_order(tmp_path):
    from crosslayer.storage.results_db import ResultsDB
    stages = []
    with ResultsDB(tmp_path / "r.db") as db:
        run_pipeline(_all_bundles(), audit_path=tmp_path / "a.jsonl", results_db=db, progress=stages.append)
    assert stages == ["decide", "audit", "explain", "remember", "report"]


def test_progress_skips_unused_stages():
    stages = []
    run_pipeline(_all_bundles(), progress=stages.append)
    assert stages == ["decide", "explain", "report"]


def test_progress_does_not_change_output():
    plain = run_pipeline(_all_bundles(), now=_fixed_now())
    watched = run_pipeline(_all_bundles(), now=_fixed_now(), progress=lambda stage: None)
    assert [(r.verdict, r.score.score) for r in plain.results] == [(r.verdict, r.score.score) for r in watched.results]
    assert plain.report_text == watched.report_text


def test_summary_is_stored(tmp_path):
    from crosslayer.explanation.llm_explainer import LLMReport
    from crosslayer.reporting.explanation import explain_session
    from crosslayer.storage.results_db import ResultsDB

    class FakeExplainer:
        def explain(self, results, bundles):
            return LLMReport([explain_session(r) for r in results], "X", "llm")

    with ResultsDB(tmp_path / "r.db") as db:
        out = run_pipeline(_all_bundles(), results_db=db, explainer=FakeExplainer())
        assert db.run(out.run_id)["summary"] == "X"
        assert db.run(out.run_id)["summary_source"] == "llm"
