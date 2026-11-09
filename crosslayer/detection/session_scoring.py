"""
Section 13 -- session scoring (Week 7, part 1).

Week 5 judged ONE flow at a time. Week 6 grouped flows into sessions and
found drift. This module joins them: it turns a whole Session into a single
verdict, using the SAME static severity weights and verdict bands as
scoring.py, so there is exactly one scoring vocabulary in the project.

How a session's score is built:
  1. Every flow in the session is judged on its own (same checks, same
     weights as analyze_flow). The session inherits its WORST flow's score:
     one clearly contradictory flow is not diluted by nine clean ones.
  2. Each drift event (User-Agent or HTTP/2 fingerprint JA4H2 changing mid-session)
     adds one "moderate" weight on top.
  3. Session checks (session_checks.py: facts that only exist across flows,
     e.g. leaf certificates minted at connection time) add their weighted
     severity points like a flow check, and each applicable one counts as
     one more applicable check.
  4. The total goes through determine_verdict(), unchanged.

Core detection path: no import from crosslayer.reference, same boundary as
consistency.py / scoring.py / spoofing_detector.py.
"""

from dataclasses import dataclass, field
from typing import Optional

from crosslayer.detection.consistency import CheckResult, run_all_checks
from crosslayer.detection.scoring import (
    DEFAULT_SCORING,
    DRIFT_EVENT_POINTS,
    ScoreResult,
    ScoringConfig,
    Verdict,
    compute_score,
    _tidy,
    determine_verdict,
)
from crosslayer.detection.session_checks import run_session_checks
from crosslayer.detection.session_grouping import DriftEvent, detect_session_drift
from crosslayer.models.session import Session

DRIFT_EVENT_WEIGHT = DRIFT_EVENT_POINTS  # default; configurable via ScoringConfig.drift_event_points


@dataclass
class FlowJudgement:
    flow_id: str
    verdict: Verdict
    score: ScoreResult
    checks: list[CheckResult]


@dataclass
class SessionResult:
    session_id: str
    verdict: Verdict
    score: ScoreResult
    flow_judgements: list[FlowJudgement]
    drift_events: list[DriftEvent]
    # Applicable or not, every session check's result (session_checks.py).
    session_checks: list[CheckResult] = field(default_factory=list)
    # A RECORD of how `score` was assembled (score = worst flow's score +
    # drift_points + session_check_points), kept so reporting/ (sub-scores,
    # the results database) can show it without repeating this module's
    # logic. Nothing in detection reads these back.
    worst_flow_id: Optional[str] = None
    drift_points: float = 0
    session_check_points: float = 0

    def summary(self) -> str:
        reasons = ", ".join(self.score.failed_checks) if self.score.failed_checks else "none"
        return (
            f"session {self.session_id}: {self.verdict} (score={self.score.score}, "
            f"{len(self.flow_judgements)} flows, {len(self.drift_events)} drift events) -- failed: {reasons}"
        )


def analyze_session(session: Session, config: ScoringConfig = DEFAULT_SCORING) -> SessionResult:
    judgements: list[FlowJudgement] = []
    for bundle in session.flows:
        checks = run_all_checks(bundle)
        score = compute_score(checks, config)
        judgements.append(FlowJudgement(bundle.flow_id, determine_verdict(score, config), score, checks))

    drift_events = detect_session_drift(session)

    if judgements:
        # Take the worst flow among those with enough evidence to be judged
        # on their own. Mixing the worst flow's SCORE with the best flow's
        # APPLICABLE COUNT used to let one thin (UNCERTAIN) flow turn a
        # session FLAGGED on borrowed evidence. Only if no flow is confident
        # do we fall back to the worst flow overall -- and then its own thin
        # applicable count keeps the session UNCERTAIN, as it should be.
        confident = [j for j in judgements if j.score.applicable_count >= config.min_applicable_checks]
        worst = max(confident or judgements, key=lambda j: j.score.score)
        base_score = worst.score.score
        applicable = worst.score.applicable_count
        failed = list(worst.score.failed_checks)
        failed_count = worst.score.failed_count
        contributions = dict(worst.score.contributions)
        worst_flow_id = worst.flow_id
    else:
        base_score, applicable, failed, failed_count, contributions = 0, 0, [], 0, {}
        worst_flow_id = None

    # Behavior evidence (drift events, session checks) is scaled by
    # behavior_weight; at 1.0 every number below is exactly what it was before.
    drift_event_points = _tidy(config.drift_event_points * config.behavior_weight)
    if drift_events:
        # A drift event is itself cross-layer evidence, so a session that has
        # one is never "not enough data" even if its single flows were thin.
        applicable = max(applicable, config.min_applicable_checks)
        failed += [f"drift:{e.field_name}" for e in drift_events]
        failed_count += len(drift_events)
        for event in drift_events:
            key = f"drift:{event.field_name}"
            contributions[key] = _tidy(contributions.get(key, 0) + drift_event_points)

    session_checks = run_session_checks(session)
    session_check_score = compute_score(session_checks, config)
    session_check_points = _tidy(session_check_score.score * config.behavior_weight)
    if session_check_score.applicable_count:
        applicable += session_check_score.applicable_count
        failed += session_check_score.failed_checks
        failed_count += session_check_score.failed_count
        for key, points in session_check_score.contributions.items():
            contributions[key] = _tidy(contributions.get(key, 0) + points * config.behavior_weight)

    drift_points = _tidy(drift_event_points * len(drift_events))
    total = base_score + drift_points + session_check_points
    session_score = ScoreResult(
        score=int(total) if float(total).is_integer() else round(total, 2),
        applicable_count=applicable,
        failed_count=failed_count,
        failed_checks=failed,
        contributions=contributions,
    )
    return SessionResult(
        session_id=session.session_id,
        verdict=determine_verdict(session_score, config),
        score=session_score,
        flow_judgements=judgements,
        drift_events=drift_events,
        session_checks=session_checks,
        worst_flow_id=worst_flow_id,
        drift_points=drift_points,
        session_check_points=session_check_points,
    )