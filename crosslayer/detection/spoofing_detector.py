"""
Section 11 -- the public entry point for the whole detector: one flow in,
one verdict out.

ARCHITECTURE BOUNDARY -- this is the file that makes the "no database"
claim checkable, not just assertable. Look at the imports below: this
module, consistency.py, and scoring.py import ONLY from crosslayer.fingerprinting
(this flow's own data) and from each other. None of them import anything
from crosslayer.reference. That's not a style preference -- it's the literal
mechanism that makes "every flow is judged only against itself" true in
code, not just in a report. crosslayer/reference/reference_enrichment.py (Week 7)
is the ONLY module in this codebase allowed to import reference data, and
it is never called from analyze_flow() below -- enrichment only ever adds
explanatory labels AFTER a verdict is already decided, it never changes the
verdict itself.

If, during a later week, someone adds `from crosslayer.reference import ...` to
this file or to consistency.py/scoring.py, that's the exact moment the
project's core claim would stop being true -- which is also why this
boundary is worth testing directly (see test_spoofing_detector.py's import-
boundary test).
"""

from dataclasses import dataclass

from crosslayer.detection.consistency import CheckResult, run_all_checks
from crosslayer.detection.scoring import DEFAULT_SCORING, ScoreResult, ScoringConfig, Verdict, compute_score, determine_verdict
from crosslayer.fingerprinting.bundle import build_flow_fingerprint
from crosslayer.models.flow import Flow
from crosslayer.models.flow_fingerprint import FlowFingerprint


@dataclass
class DetectionResult:
    flow_id: str
    verdict: Verdict
    score: ScoreResult
    checks: list[CheckResult]
    bundle: FlowFingerprint

    def summary(self) -> str:
        """One-line, human-readable summary -- what you'd want on screen
        during a live demo, or as the headline of an audit log entry."""
        if self.score.failed_count == 0:
            return f"{self.flow_id}: {self.verdict} (score={self.score.score}, {self.score.applicable_count} checks applicable)"
        reasons = ", ".join(self.score.failed_checks)
        return f"{self.flow_id}: {self.verdict} (score={self.score.score}) -- failed: {reasons}"


def analyze_flow(flow: Flow, config: ScoringConfig = DEFAULT_SCORING) -> DetectionResult:
    """The one function this whole project builds up to: take a captured
    flow, bundle its cross-layer fingerprints, run every consistency check
    against that bundle, score the results, and return a verdict -- with
    the full evidence trail (every CheckResult) attached, not just the
    final answer, so Week 10's explanation layer and the audit log always
    have the "why" available, not just the "what"."""
    bundle = build_flow_fingerprint(flow)
    checks = run_all_checks(bundle)
    score = compute_score(checks, config)
    verdict = determine_verdict(score, config)

    return DetectionResult(
        flow_id=flow.flow_id,
        verdict=verdict,
        score=score,
        checks=checks,
        bundle=bundle,
    )