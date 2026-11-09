"""
Section 10 -- Scoring. Turns a list of consistency.py's CheckResults into a
numeric score and a four-state verdict.

Weights are STATIC and rule-based, on purpose -- not learned, not a trained
classifier. This was an explicit, deliberate project decision (see
docs/architecture.md): a live detection decision should be explainable in
one sentence ("this flow scored 40 because its ALPN promise contradicted
its actual HTTP traffic"), not "the model's weights say so." A trained
classifier is still useful for OFFLINE evaluation of how well these rules
perform against a labeled dataset (Week 9) -- it's just never what a live
flow's verdict is computed from.

All numbers live in a ScoringConfig. The module constants below are its
defaults; crosslayer/config/config.yaml can override every one of them (loaded by
crosslayer/config_manager/config_loader.load_scoring_config and passed in by the
pipeline). This module never reads files itself, so the decision path has
no hidden inputs: the same CheckResults + the same ScoringConfig always give
the same verdict.

Per-layer weights: each check names the layers it compared (consistency.py
CHECK_LAYERS). A failed check contributes
    severity_points[severity] * mean(layer_weights[layer] for its layers)
with an unlisted layer weighing 1.0 -- so with no layer weights configured,
scoring is exactly the plain severity sum.
"""

from dataclasses import dataclass, field
from typing import Literal, Mapping

from crosslayer.detection.consistency import CheckResult

Verdict = Literal["CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED"]

# Points added to the score for each FAILED, APPLICABLE check, by severity.
# A single critical failure (e.g. a protocol-rule violation) is enough on
# its own to cross into FLAGGED -- see determine_verdict() below.
SEVERITY_WEIGHTS = {
    "critical": 40,
    "moderate": 20,
    "minor": 10,
}

# A flow needs at least this many APPLICABLE checks before we're willing to
# call it CONSISTENT or score it at all meaningfully -- below this, there
# simply isn't enough cross-layer data in this capture to make a confident
# call either way, and guessing would defeat the point of the UNCERTAIN
# state. E.g. a flow that's TCP+TLS only, with no HTTP request ever
# observed, might only have 1-2 applicable checks.
MIN_APPLICABLE_CHECKS_FOR_CONFIDENCE = 2

# Score thresholds. A score of 0 with enough applicable checks is
# CONSISTENT. Anything from 1 up to (but not including) one critical
# failure's worth of weight is SUSPICIOUS -- some disagreement, but not
# severe enough alone to call it an active match for impersonation. Hitting
# or exceeding a single critical failure's weight is FLAGGED.
SUSPICIOUS_MAX_SCORE = SEVERITY_WEIGHTS["critical"] - 1  # 39
FLAGGED_MIN_SCORE = SEVERITY_WEIGHTS["critical"]          # 40


DRIFT_EVENT_POINTS = SEVERITY_WEIGHTS["moderate"]

# Multiplies the session-level "Behavior" evidence: drift-event points and
# session-check points (the latter on top of their own layer weight). 1.0 =
# unweighted, byte-identical to the scoring before this knob existed.
BEHAVIOR_WEIGHT = 1.0


@dataclass(frozen=True)
class ScoringConfig:
    severity_points: Mapping[str, float] = field(default_factory=lambda: dict(SEVERITY_WEIGHTS))
    layer_weights: Mapping[str, float] = field(default_factory=dict)   # unlisted layer -> 1.0
    min_applicable_checks: int = MIN_APPLICABLE_CHECKS_FOR_CONFIDENCE
    flagged_min_score: float = FLAGGED_MIN_SCORE
    drift_event_points: float = DRIFT_EVENT_POINTS
    behavior_weight: float = BEHAVIOR_WEIGHT

    def layer_multiplier(self, layers: tuple[str, ...]) -> float:
        if not layers:
            return 1.0
        return sum(float(self.layer_weights.get(layer, 1.0)) for layer in layers) / len(layers)


DEFAULT_SCORING = ScoringConfig()


def _tidy(value: float):
    """Keep integer scores as ints (stable audit-log hashes, readable output)."""
    value = round(value, 2)
    return int(value) if float(value).is_integer() else value


@dataclass
class ScoreResult:
    score: float
    applicable_count: int
    failed_count: int
    failed_checks: list[str]  # check_name of every applicable, failed check
    # check_name -> points it added, so a verdict can be explained exactly.
    contributions: dict[str, float] = field(default_factory=dict)


def compute_score(results: list[CheckResult], config: ScoringConfig = DEFAULT_SCORING) -> ScoreResult:
    """Adds each applicable, failed check's weighted severity points.
    Inapplicable checks contribute nothing -- they're neither evidence of
    consistency nor of contradiction, just absence of data."""
    score = 0.0
    applicable_count = 0
    failed_checks: list[str] = []
    contributions: dict[str, float] = {}

    for result in results:
        if not result.applicable:
            continue
        applicable_count += 1
        if not result.passed:
            points = _tidy(config.severity_points[result.severity] * config.layer_multiplier(result.layers))
            score += points
            contributions[result.check_name] = points
            failed_checks.append(result.check_name)

    return ScoreResult(
        score=_tidy(score),
        applicable_count=applicable_count,
        failed_count=len(failed_checks),
        failed_checks=failed_checks,
        contributions=contributions,
    )


def determine_verdict(score_result: ScoreResult, config: ScoringConfig = DEFAULT_SCORING) -> Verdict:
    """Maps a ScoreResult to one of the four verdict states.

    UNCERTAIN takes priority over everything else: if there wasn't enough
    cross-layer data to run a confident set of checks, we say so rather than
    defaulting to CONSISTENT (which would silently treat "we don't know" the
    same as "we checked and it's fine") or defaulting to FLAGGED (which
    would punish a flow for a capture gap, not for anything it actually
    did).
    """
    if score_result.applicable_count < config.min_applicable_checks:
        return "UNCERTAIN"
    if score_result.score == 0:
        return "CONSISTENT"
    if score_result.score < config.flagged_min_score:
        return "SUSPICIOUS"
    return "FLAGGED"