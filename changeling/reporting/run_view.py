"""
RunView -- one display-only picture of an analysis run, from either source:

  build_live_run_view(out, bundles, scoring)   a PipelineOutput just produced
  build_stored_run_view(db, run_id)             a run read back from data/results.db

Both produce the SAME RunView for the same run (tests/test_run_view.py checks
`live.to_dict() == stored.to_dict()` on the demo and a real FoxIO capture).
That is what lets the GUI's History screen reopen any past run without the
pcap, and what keeps the report, the GUI and the CSV export telling one story.

DISPLAY ONLY. Nothing here decides anything:
  * verdicts, scores and check results are copied, never recomputed;
  * a stored run is shown exactly as it was decided then (never re-scored);
  * per-layer sub-scores come from subscores.py, built from the score parts
    session_scoring.py recorded (worst flow, drift points, session-check
    points). A run stored before schema v2 lacks those parts, so its sessions
    get `subscores=None` ("unavailable") rather than a guess;
  * changeling/detection/ never imports this module (AST-tested).

Normalisation (so both sources compare equal): numbers go through
scoring._tidy (SQLite hands back 40.0 for 40); evidence, bundle and scoring
dicts are JSON round-tripped (tuples -> lists, datetimes -> ISO strings);
flows sort by (captured_at, flow_id); sessions keep the pipeline's order.
"""

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional

from changeling.detection.scoring import _tidy
from changeling.reporting.subscores import GroupScore, mismatch_class, session_subscores

FLOW_FIELDS = ("sni", "http_host", "user_agent", "ja4t", "ja4", "ja4s", "ja4q", "ja4h", "ja4h2", "ja4x")


def _norm(value: Any) -> Any:
    return json.loads(json.dumps(value, sort_keys=True, default=str))


def _num(value):
    return None if value is None else _tidy(float(value))


@dataclass
class CheckRow:
    check_name: str
    applicable: bool
    passed: bool
    severity: str
    layers: tuple[str, ...]
    points: float
    detail: str
    evidence: dict


@dataclass
class FlowRow:
    flow_id: str
    session_id: Optional[str]
    captured_at: str
    protocol: str
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    sni: Optional[str]
    http_host: Optional[str]
    user_agent: Optional[str]
    ja4t: Optional[str]
    ja4: Optional[str]
    ja4s: Optional[str]
    ja4q: Optional[str]
    ja4h: Optional[str]
    ja4h2: Optional[str]
    ja4x: Optional[str]
    decrypted: bool
    verdict: Optional[str]
    score: Optional[float]
    applicable: int
    passed: int
    failed_checks: list[str]
    mismatch_class: str
    checks: list[CheckRow]
    bundle: dict


@dataclass
class SessionRow:
    session_id: str
    src_ip: Optional[str]
    verdict: str
    score: float
    flow_ids: list[str]
    worst_flow_id: Optional[str]
    failed_checks: list[str]
    drift_events: list[dict]          # {flow_id, field, baseline, observed}
    session_checks: list[CheckRow]
    explanation: Optional[str]
    explanation_source: Optional[str]
    subscores: Optional[dict[str, GroupScore]]   # None = stored before schema v2


@dataclass
class RunView:
    run_id: Optional[str]
    created_at: Optional[str]
    source: Optional[str]
    keylog_used: bool
    scoring: dict
    summary: str
    summary_source: Optional[str]
    sessions: list[SessionRow]
    flows: list[FlowRow]
    statistics: dict = field(default_factory=dict)
    # Ground-truth label of a stored run (results_db labels row), else None.
    # Display/evaluation only.
    label: Optional[dict] = None

    def to_dict(self) -> dict:
        return _norm(asdict(self))

    def session(self, session_id: str) -> Optional[SessionRow]:
        return next((s for s in self.sessions if s.session_id == session_id), None)


def session_labels(label_row: Optional[dict], session_ids) -> dict[str, str]:
    """session_id -> actual label for the sessions a run's label is about
    (`in_scope_sessions`; None = every session). {} for an unlabeled run."""
    if not label_row:
        return {}
    scope = label_row.get("in_scope_sessions")
    return {sid: label_row["label"] for sid in session_ids if scope is None or sid in scope}


# ---- shared assembly ---------------------------------------------------------

def _flow_row(bundle: dict, session_id, verdict, score, checks: list[CheckRow]) -> FlowRow:
    applicable = [c for c in checks if c.applicable]
    return FlowRow(
        flow_id=bundle["flow_id"], session_id=session_id, captured_at=bundle["captured_at"],
        protocol=bundle["protocol"], src_ip=bundle.get("src_ip", ""), src_port=bundle.get("src_port"),
        dst_ip=bundle.get("dst_ip", ""), dst_port=bundle.get("dst_port"),
        sni=bundle.get("sni"), http_host=bundle.get("http_host_header"), user_agent=bundle.get("user_agent"),
        **{f: bundle.get(f) for f in FLOW_FIELDS if f not in ("sni", "http_host", "user_agent")},
        decrypted=bool(bundle.get("decrypted")), verdict=verdict, score=_num(score),
        applicable=len(applicable), passed=sum(1 for c in applicable if c.passed),
        failed_checks=[c.check_name for c in applicable if not c.passed],
        mismatch_class=mismatch_class(checks), checks=checks, bundle=bundle)


def _finish(run: dict, sessions: list[SessionRow], flows: list[FlowRow], history_db) -> RunView:
    from changeling.reporting.statistics import compute_statistics

    flows.sort(key=lambda f: (f.captured_at, f.flow_id))
    order = {f.flow_id: i for i, f in enumerate(flows)}
    for s in sessions:
        s.flow_ids.sort(key=lambda fid: order.get(fid, len(order)))
    seen = None
    if history_db is not None and run.get("created_at"):
        ja4s = {f.ja4 for f in flows if f.ja4}
        seen = history_db.fingerprints_seen_before("ja4", ja4s, before=run["created_at"])
    view = RunView(sessions=sessions, flows=flows, **run)
    view.statistics = compute_statistics(sessions, flows, seen_before=seen)
    return view


# ---- live --------------------------------------------------------------------

def _check_row(check, points) -> CheckRow:
    return CheckRow(check.check_name, bool(check.applicable), bool(check.passed), str(check.severity),
                    tuple(check.layers), _tidy(float(points)), check.detail, _norm(check.evidence))


def build_live_run_view(out, bundles, scoring, *, source=None, keylog_used=False,
                        created_at: Optional[datetime] = None, history_db=None) -> RunView:
    bundles = list(bundles)
    scoring_dict = _norm(asdict(scoring))
    weights = scoring_dict.get("layer_weights") or {}
    explanations = {e.session_id: e for e in out.explanations}

    session_of, judgement_of = {}, {}
    for result in out.results:
        for judgement in result.flow_judgements:
            session_of[judgement.flow_id] = result.session_id
            judgement_of[judgement.flow_id] = judgement

    flows: list[FlowRow] = []
    rows_by_id: dict[str, FlowRow] = {}
    for bundle in bundles:
        j = judgement_of.get(bundle.flow_id)
        checks = [_check_row(c, j.score.contributions.get(c.check_name, 0)) for c in j.checks] if j else []
        row = _flow_row(_norm(bundle.to_dict()), session_of.get(bundle.flow_id),
                        j.verdict if j else None, j.score.score if j else None, checks)
        flows.append(row)
        rows_by_id[row.flow_id] = row

    sessions: list[SessionRow] = []
    src_ip_of: dict = {}          # session -> its first flow's source address (one pass, not one per session)
    for b in bundles:
        src_ip_of.setdefault(session_of.get(b.flow_id), b.src_ip)
    for result in out.results:
        session_checks = [_check_row(c, 0 if c.passed else result.score.contributions.get(c.check_name, 0))
                          for c in result.session_checks]
        worst = rows_by_id.get(result.worst_flow_id)
        explanation = explanations.get(result.session_id)
        sessions.append(SessionRow(
            session_id=result.session_id,
            src_ip=src_ip_of.get(result.session_id),
            verdict=result.verdict, score=_tidy(float(result.score.score)),
            flow_ids=[j.flow_id for j in result.flow_judgements], worst_flow_id=result.worst_flow_id,
            failed_checks=list(result.score.failed_checks),
            drift_events=[{"flow_id": e.flow_id, "field": e.field_name, "baseline": e.baseline_value,
                           "observed": e.observed_value} for e in result.drift_events],
            session_checks=session_checks,
            explanation=explanation.to_text() if explanation else None,
            explanation_source=getattr(explanation, "source", None) if explanation else None,
            subscores=session_subscores(worst.checks if worst else [], result.drift_points, session_checks,
                                        result.session_check_points, weights)))

    created = created_at.isoformat() if created_at else None
    if history_db is not None and out.run_id:
        # A stored run's timestamp is authoritative (record_run stamps it when
        # the caller passed no `now`), so live and stored views agree and
        # seen-before has a cut-off in real CLI/GUI runs.
        stored = history_db.run(out.run_id)
        created = stored["created_at"] if stored else created
    run = dict(run_id=out.run_id, created_at=created, source=source,
               keylog_used=bool(keylog_used), scoring=scoring_dict, summary=out.summary or "",
               summary_source=out.explanation_source if out.summary else None)
    return _finish(run, sessions, flows, history_db)


# ---- stored ------------------------------------------------------------------

class UnknownRun(LookupError):
    """No stored run has this id (the GUI answers 404). Deliberately not a
    KeyError, so an internal KeyError can never pass for "unknown run"."""


def build_stored_run_view(db, run_id: str) -> RunView:
    """`db`: an open changeling.storage.results_db.ResultsDB (read-only is fine; a
    schema-v1 file lacks the v2 columns, read with .get()). UnknownRun if
    run_id is unknown."""
    run_row = db.run(run_id)
    if run_row is None:
        raise UnknownRun(run_id)
    scoring_dict = run_row["scoring"] or {}
    weights = scoring_dict.get("layer_weights") or {}

    checks_by_flow: dict[str, list[CheckRow]] = {}
    for c in db.run_checks(run_id):
        checks_by_flow.setdefault(c["flow_id"], []).append(CheckRow(
            c["check_name"], bool(c["applicable"]), bool(c["passed"]), c["severity"], tuple(c["layers"]),
            _tidy(float(c["points"])), c["detail"], c["evidence"]))

    flows: list[FlowRow] = []
    rows_by_id: dict[str, FlowRow] = {}
    for f in db.run_flows(run_id):
        row = _flow_row(f["bundle"], f["session_id"], f["verdict"], f["score"],
                        checks_by_flow.get(f["flow_id"], []))
        flows.append(row)
        rows_by_id[row.flow_id] = row

    drift: dict[str, list[dict]] = {}
    for d in db.run_drift_events(run_id):
        drift.setdefault(d["session_id"], []).append(
            {"flow_id": d["flow_id"], "field": d["field"], "baseline": d["baseline"], "observed": d["observed"]})

    flow_ids_of: dict[str, list[str]] = {}
    for f in flows:
        flow_ids_of.setdefault(f.session_id, []).append(f.flow_id)

    sessions: list[SessionRow] = []
    for s in db.run_sessions(run_id):
        session_checks = checks_by_flow.get(f"session:{s['session_id']}", [])
        if s.get("drift_points") is None or s.get("session_check_points") is None:
            subscores = None          # stored before schema v2: parts unknown, never guessed
        else:
            worst = rows_by_id.get(s.get("worst_flow_id"))
            subscores = session_subscores(worst.checks if worst else [], s["drift_points"], session_checks,
                                          s["session_check_points"], weights)
        sessions.append(SessionRow(
            session_id=s["session_id"], src_ip=s["src_ip"], verdict=s["verdict"], score=_tidy(float(s["score"])),
            flow_ids=list(flow_ids_of.get(s["session_id"], [])),
            worst_flow_id=s.get("worst_flow_id"), failed_checks=list(s["failed_checks"]),
            drift_events=drift.get(s["session_id"], []), session_checks=session_checks,
            explanation=s["explanation"], explanation_source=s["explanation_source"], subscores=subscores))

    run = dict(run_id=run_id, created_at=run_row["created_at"], source=run_row["source"],
               keylog_used=bool(run_row["keylog_used"]), scoring=scoring_dict, summary=run_row.get("summary") or "",
               summary_source=run_row.get("summary_source"), label=db.label(run_id))
    return _finish(run, sessions, flows, db)
