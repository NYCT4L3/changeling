"""
Per-layer sub-scores and layer-pair mismatch classes -- DISPLAY ONLY.

Spec section 12 asks for TLS / TCP / HTTP / certificate / behavior scores. The
detector computes ONE score per session (detection/scoring.py +
session_scoring.py); this module only splits that score up so a reader can see
which layers it came from. Nothing here is ever read back into a verdict, and
no module in crosslayer/detection/ imports it (tests/test_run_view.py AST-scans that).

How the split works (and why it always adds up exactly):
  A failed check's points are severity x mean(layer weights) (scoring.py). A
  check with layers (l1..ln) is split as  points x w_l / sum(w), i.e. each
  layer gets severity x w_l / n -- the shares sum back to the check's points.
  Layers that map to the same group (tls + server_tls -> TLS) are merged.
  Session scope = the worst confident flow's checks (the flow whose score the
  session took) + a Behavior group holding the drift points and the
  session-check points. Those parts are recorded by session_scoring.py on the
  SessionResult (and in the results DB), so this module never repeats the
  session-scoring logic -- it just distributes numbers it was given.

Coverage (`applicable` / `passed` per group) separates "TLS 0 because TLS
agreed" from "TLS 0 because TLS wasn't visible".

Mismatch class (spec 20 graph 2 / spec 22): for one flow, which layer pair its
failed checks set against each other -- "TLS/HTTP", "TLS/Cert", "TCP-only",
... -- or "Multiple" when a check spans three layers (the OS check) or the
flow's failures fall into more than one class; "None" when nothing failed.
"""

from dataclasses import dataclass
from typing import Mapping

from crosslayer.detection.scoring import _tidy

GROUPS = ("TLS", "TCP", "HTTP", "Certificate", "DNS", "Behavior")
LAYER_GROUP = {"tls": "TLS", "server_tls": "TLS", "tcp": "TCP", "http": "HTTP",
               "certificate": "Certificate", "dns": "DNS"}
SHORT = {"Certificate": "Cert"}
SHORT_ORDER = ("TLS", "TCP", "HTTP", "Cert", "DNS")


@dataclass(frozen=True)
class GroupScore:
    points: float
    applicable: int
    passed: int


def split_points(points: float, layers: tuple[str, ...], layer_weights: Mapping[str, float]) -> dict[str, float]:
    """group -> share of `points`; unlisted layer weight = 1.0 (as in ScoringConfig)."""
    known = [layer for layer in layers if layer in LAYER_GROUP]
    if not points or not known:
        return {}
    weights = [float(layer_weights.get(layer, 1.0)) for layer in known]
    total = sum(weights)
    raw: dict[str, float] = {}
    for layer, weight in zip(known, weights):
        group = LAYER_GROUP[layer]
        raw[group] = raw.get(group, 0) + points * (weight / total if total else 1 / len(known))
    # Round every share but the last; the last takes the remainder, so the
    # shares add up to `points` exactly (20/3 -> 6.67 + 6.67 + 6.66, not 20.01).
    groups = list(raw)
    shares = {g: _tidy(raw[g]) for g in groups[:-1]}
    shares[groups[-1]] = _tidy(points - sum(shares.values()))
    return shares


def _groups_of(layers) -> list[str]:
    seen: list[str] = []
    for layer in layers:
        group = LAYER_GROUP.get(layer)
        if group and group not in seen:
            seen.append(group)
    return seen


def session_subscores(worst_checks, drift_points: float, session_checks, session_check_points: float,
                      layer_weights: Mapping[str, float]) -> dict[str, GroupScore]:
    """`worst_checks` / `session_checks`: CheckRow-like objects (applicable,
    passed, layers, points). Returns every group in GROUPS order."""
    points = {g: 0.0 for g in GROUPS}
    applicable = {g: 0 for g in GROUPS}
    passed = {g: 0 for g in GROUPS}
    for check in worst_checks:
        if not check.applicable:
            continue
        for group in _groups_of(check.layers):
            applicable[group] += 1
            passed[group] += int(bool(check.passed))
        if not check.passed:
            for group, share in split_points(check.points, check.layers, layer_weights).items():
                points[group] += share
    points["Behavior"] = (drift_points or 0) + (session_check_points or 0)
    for check in session_checks:
        if check.applicable:
            applicable["Behavior"] += 1
            passed["Behavior"] += int(bool(check.passed))
    return {g: GroupScore(_tidy(points[g]), applicable[g], passed[g]) for g in GROUPS}


def _class_of(layers) -> str:
    shorts = {SHORT.get(g, g) for g in _groups_of(layers)}
    ordered = [s for s in SHORT_ORDER if s in shorts]
    if not ordered:
        return "None"
    if len(ordered) == 1:
        return f"{ordered[0]}-only"
    if len(ordered) == 2:
        return f"{ordered[0]}/{ordered[1]}"
    return "Multiple"


def mismatch_class(checks) -> str:
    classes = {_class_of(c.layers) for c in checks if c.applicable and not c.passed}
    classes.discard("None")
    if not classes:
        return "None"
    return classes.pop() if len(classes) == 1 else "Multiple"
