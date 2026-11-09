"""
Week 9 -- evaluation metrics.

Scores the detector against the human-labeled scenarios in crosslayer/dataset.

Positive class = "spoofed". Prediction policy (stated, not hidden):
  - ALERT  = SUSPICIOUS or FLAGGED   (default "lenient" policy)
  - strict = FLAGGED only            (use strict=True)
  - UNCERTAIN is an abstention: it is never counted as an alert, and it is
    reported separately as abstained -- the detector declining to judge is
    different from judging "fine".

Only "benign" and "spoofed" sessions enter the confusion matrix. "anomalous"
(e.g. self-signed cert) and "unknown" (too little data) are reported
separately so they can't silently inflate or deflate precision/recall.
Core path: never imports crosslayer.reference.
"""

from dataclasses import dataclass, field

from crosslayer.dataset.scenarios import LabeledScenario
from crosslayer.detection.session_grouping import group_into_sessions
from crosslayer.detection.scoring import DEFAULT_SCORING, ScoringConfig
from crosslayer.detection.session_scoring import analyze_session

LENIENT_ALERTS = frozenset({"SUSPICIOUS", "FLAGGED"})
STRICT_ALERTS = frozenset({"FLAGGED"})


def _ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


@dataclass
class EvaluationReport:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    abstained_benign: int = 0     # UNCERTAIN on a benign session
    abstained_spoofed: int = 0    # UNCERTAIN on a spoofed session
    anomalous_alerted: int = 0
    anomalous_total: int = 0
    unknown_abstained: int = 0
    unknown_total: int = 0
    verdict_mismatches: list = field(default_factory=list)  # (scenario_id, expected, actual)

    @property
    def precision(self) -> float:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float:
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def false_positive_rate(self) -> float:
        return _ratio(self.fp, self.fp + self.tn)

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return _ratio(2 * p * r, 1) / (p + r) if (p + r) else 0.0

    @property
    def accuracy(self) -> float:
        return _ratio(self.tp + self.tn, self.tp + self.tn + self.fp + self.fn)

    @property
    def abstention_rate(self) -> float:
        judged = self.tp + self.fp + self.tn + self.fn
        abstained = self.abstained_benign + self.abstained_spoofed
        return _ratio(abstained, judged + abstained)

    def record(self, label_id: str, category: str, expected_verdict, verdict: str, alerts=LENIENT_ALERTS) -> None:
        """Count one judged session. Shared by the synthetic scenarios and
        the labeled real captures (evaluation/real_captures.py) so both use
        exactly the same policy. `expected_verdict` None = no exact verdict
        was claimed, only a category."""
        alerted = verdict in alerts
        if expected_verdict is not None and verdict != expected_verdict:
            self.verdict_mismatches.append((label_id, expected_verdict, verdict))
        if category == "spoofed":
            if verdict == "UNCERTAIN":
                self.abstained_spoofed += 1
            elif alerted:
                self.tp += 1
            else:
                self.fn += 1
        elif category == "benign":
            if verdict == "UNCERTAIN":
                self.abstained_benign += 1
            elif alerted:
                self.fp += 1
            else:
                self.tn += 1
        elif category == "anomalous":
            self.anomalous_total += 1
            self.anomalous_alerted += int(alerted)
        elif category == "unknown":
            self.unknown_total += 1
            self.unknown_abstained += int(verdict == "UNCERTAIN")

    def summary(self) -> str:
        return (
            f"confusion: TP={self.tp} FP={self.fp} TN={self.tn} FN={self.fn} | "
            f"precision={self.precision:.2f} recall={self.recall:.2f} "
            f"FPR={self.false_positive_rate:.2f} F1={self.f1:.2f} accuracy={self.accuracy:.2f} | "
            f"abstained={self.abstained_benign + self.abstained_spoofed} | "
            f"anomalous alerted {self.anomalous_alerted}/{self.anomalous_total} | "
            f"unknown abstained {self.unknown_abstained}/{self.unknown_total} | "
            f"label disagreements={len(self.verdict_mismatches)}"
        )


def evaluate(scenarios: list[LabeledScenario], strict: bool = False,
             scoring: ScoringConfig = DEFAULT_SCORING) -> EvaluationReport:
    alerts = STRICT_ALERTS if strict else LENIENT_ALERTS
    report = EvaluationReport()
    for scenario in scenarios:
        for session in group_into_sessions(list(scenario.bundles)):
            verdict = analyze_session(session, scoring).verdict
            report.record(scenario.scenario_id, scenario.category, scenario.expected_verdict, verdict, alerts)
    return report