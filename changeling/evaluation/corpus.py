"""Evaluation from the labels stored in the results database (spec 5.3).

The stored session verdicts of every labeled run are tallied with the same
policy as the synthetic scenarios and `evaluate-captures`
(`EvaluationReport.record`). Only the sessions a label is about count
(`in_scope_sessions`; None = all). A capture stored twice with a label each
time (analyzed and labeled in History, then imported from labels.yaml) is
counted ONCE: runs with the same set of flows are the same capture; the
labels.yaml copy wins, then the earliest. The other is listed with
`duplicate_of` and 0 sessions scored. The label's `expect` (labels.yaml) is
passed on, so a verdict other than the expected one is listed as a mismatch. Read-only: works on a ResultsDB opened
with read_only=True, and never re-scores anything -- it shows what was
decided when each run was stored. `detection/*` never imports this module.
"""

from changeling.evaluation.metrics import LENIENT_ALERTS, STRICT_ALERTS, EvaluationReport
from changeling.reporting.run_view import session_labels


def evaluate_labeled_runs(db, strict: bool = False) -> tuple[EvaluationReport, list[dict]]:
    alerts = STRICT_ALERTS if strict else LENIENT_ALERTS
    report = EvaluationReport()
    runs_by_id = {r["run_id"]: r for r in db.runs()}
    rows = []
    ordered = sorted(db.labels().items(), key=lambda kv: runs_by_id.get(kv[0], {}).get("created_at", ""))
    # the same capture stored twice: one counted copy per set of flows
    flow_sets = {run_id: frozenset(f["flow_id"] for f in db.run_flows(run_id)) for run_id, _ in ordered}
    counted: dict[frozenset, str] = {}
    for run_id, label in sorted(ordered, key=lambda kv: kv[1]["origin"] != "labels.yaml"):    # stable: yaml first
        if flow_sets[run_id]:
            counted.setdefault(flow_sets[run_id], run_id)
    for run_id, label in ordered:
        sessions = db.run_sessions(run_id)
        wanted = session_labels(label, [s["session_id"] for s in sessions])
        duplicate_of = counted.get(flow_sets[run_id], run_id)
        if duplicate_of != run_id:
            wanted = {}
        scored = 0
        for s in sessions:
            actual = wanted.get(s["session_id"])
            if actual is None:
                continue
            report.record(run_id, actual, label.get("expect"), s["verdict"], alerts)
            scored += 1
        run = runs_by_id.get(run_id, {})
        rows.append({"run_id": run_id, "source": run.get("source"), "created_at": run.get("created_at"),
                     "label": label["label"], "category": label.get("category"), "origin": label["origin"],
                     "sessions_scored": scored, "duplicate_of": duplicate_of if duplicate_of != run_id else None})
    return report, rows
