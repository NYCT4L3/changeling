"""Unit tests for scoring.py: compute_score() and determine_verdict()."""

from crosslayer.detection.consistency import CheckResult
from crosslayer.detection.scoring import compute_score, determine_verdict


def _result(name, applicable, passed, severity="critical"):
    return CheckResult(check_name=name, applicable=applicable, passed=passed, severity=severity, detail="")


# ---------------------------------------------------------------------------
# compute_score
# ---------------------------------------------------------------------------

def test_compute_score_empty_list():
    score = compute_score([])
    assert score.score == 0
    assert score.applicable_count == 0
    assert score.failed_count == 0
    assert score.failed_checks == []


def test_compute_score_ignores_inapplicable_results():
    results = [
        _result("a", applicable=False, passed=False, severity="critical"),
        _result("b", applicable=True, passed=True, severity="critical"),
    ]
    score = compute_score(results)
    assert score.score == 0
    assert score.applicable_count == 1
    assert score.failed_count == 0


def test_compute_score_sums_weights_for_failed_applicable_checks():
    results = [
        _result("critical_fail", applicable=True, passed=False, severity="critical"),
        _result("moderate_fail", applicable=True, passed=False, severity="moderate"),
        _result("minor_fail", applicable=True, passed=False, severity="minor"),
        _result("a_pass", applicable=True, passed=True, severity="critical"),
    ]
    score = compute_score(results)
    assert score.score == 40 + 20 + 10
    assert score.applicable_count == 4
    assert score.failed_count == 3
    assert score.failed_checks == ["critical_fail", "moderate_fail", "minor_fail"]


# ---------------------------------------------------------------------------
# determine_verdict
# ---------------------------------------------------------------------------

def test_verdict_uncertain_when_too_few_applicable_checks():
    results = [_result("a", applicable=True, passed=True)]  # only 1 applicable
    assert determine_verdict(compute_score(results)) == "UNCERTAIN"


def test_verdict_uncertain_overrides_a_zero_score_with_no_data():
    assert determine_verdict(compute_score([])) == "UNCERTAIN"


def test_verdict_consistent_when_enough_checks_all_pass():
    results = [
        _result("a", applicable=True, passed=True),
        _result("b", applicable=True, passed=True),
        _result("c", applicable=True, passed=True),
    ]
    assert determine_verdict(compute_score(results)) == "CONSISTENT"


def test_verdict_suspicious_for_moderate_only_failure():
    results = [
        _result("a", applicable=True, passed=True),
        _result("b", applicable=True, passed=False, severity="moderate"),  # score 20
    ]
    assert determine_verdict(compute_score(results)) == "SUSPICIOUS"


def test_verdict_flagged_for_single_critical_failure():
    results = [
        _result("a", applicable=True, passed=True),
        _result("b", applicable=True, passed=False, severity="critical"),  # score 40
    ]
    assert determine_verdict(compute_score(results)) == "FLAGGED"


def test_verdict_flagged_when_accumulated_minor_failures_cross_critical_threshold():
    results = [
        _result("a", applicable=True, passed=False, severity="moderate"),  # 20
        _result("b", applicable=True, passed=False, severity="moderate"),  # 20
    ]
    # 40 total, same threshold as one critical failure
    assert determine_verdict(compute_score(results)) == "FLAGGED"