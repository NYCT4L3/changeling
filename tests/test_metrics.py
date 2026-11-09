"""Tests for evaluation metrics: arithmetic, policy, abstention handling, real dataset."""

import ast
from pathlib import Path

import pytest

from crosslayer.dataset.scenarios import LabeledScenario, build_scenarios
from crosslayer.evaluation.metrics import EvaluationReport, evaluate


def test_metric_arithmetic():
    r = EvaluationReport(tp=6, fp=2, tn=8, fn=4)
    assert r.precision == pytest.approx(6 / 8)
    assert r.recall == pytest.approx(6 / 10)
    assert r.false_positive_rate == pytest.approx(2 / 10)
    assert r.accuracy == pytest.approx(14 / 20)
    assert r.f1 == pytest.approx(2 * 0.75 * 0.6 / (0.75 + 0.6))


def test_empty_report_never_divides_by_zero():
    r = EvaluationReport()
    assert (r.precision, r.recall, r.false_positive_rate, r.f1, r.accuracy, r.abstention_rate) == (0, 0, 0, 0, 0, 0)


def test_abstention_rate():
    r = EvaluationReport(tp=1, tn=1, abstained_benign=1, abstained_spoofed=1)
    assert r.abstention_rate == pytest.approx(0.5)


def test_real_dataset_lenient_policy():
    r = evaluate(build_scenarios())
    assert (r.tp, r.fp, r.tn, r.fn) == (11, 0, 7, 0)
    assert r.precision == 1.0 and r.recall == 1.0 and r.false_positive_rate == 0.0
    assert r.anomalous_alerted == r.anomalous_total == 1
    assert r.unknown_abstained == r.unknown_total == 1
    assert r.verdict_mismatches == []


def test_strict_policy_misses_suspicious_only_cases():
    r = evaluate(build_scenarios(), strict=True)
    # legacy-TLS, single-drift, SNI-vs-DNS and the two OS-mismatch spoofs only reach SUSPICIOUS, so strict mode misses them
    assert r.fn == 5 and r.tp == 6 and r.fp == 0
    assert r.recall == pytest.approx(6 / 11)


def test_wrong_detection_shows_up_as_false_negative_and_mismatch():
    benign_looking_spoof = build_scenarios()[0]  # a clean flow...
    mislabeled = LabeledScenario("mislabeled", "clean flow labeled spoofed", "spoofed", "FLAGGED", 1, benign_looking_spoof.bundles)
    r = evaluate([mislabeled])
    assert r.fn == 1 and r.tp == 0
    assert r.verdict_mismatches == [("mislabeled", "FLAGGED", "CONSISTENT")]


def test_uncertain_is_abstention_not_alert_or_negative():
    thin = next(s for s in build_scenarios() if s.scenario_id == "unknown_thin_flow")
    as_benign = LabeledScenario("t", "thin labeled benign", "benign", "UNCERTAIN", 1, thin.bundles)
    r = evaluate([as_benign])
    assert r.abstained_benign == 1 and r.tn == 0 and r.fp == 0


def test_metrics_module_never_imports_reference():
    path = Path(__file__).resolve().parent.parent / "crosslayer" / "evaluation" / "metrics.py"
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
        assert not any(m.startswith("crosslayer.reference") for m in mods)