"""Evaluation from the labels stored in the results database (spec 5.3).

The stored session verdicts of every labeled run are tallied with the same
policy as the synthetic scenarios and `evaluate-captures`
(`EvaluationReport.record`). Only the sessions a label is about count
(`in_scope_sessions`; None = all). Read-only: works on a ResultsDB opened
with read_only=True, and never re-scores anything -- it shows what was
decided when each run was stored. `detection/*` never imports this module.
"""

from crosslayer.evaluation.metrics import LENIENT_ALERTS, STRICT_ALERTS, EvaluationReport
from crosslayer.reporting.run_view import session_labels


def evaluate_labeled_runs(db, strict: bool = False) -> tuple[EvaluationReport, list[dict]]:
    alerts = STRICT_ALERTS if strict else LENIENT_ALERTS
    report = EvaluationReport()
    runs_by_id = {r["run_id"]: r for r in db.runs()}
    rows = []
    for run_id, label in sorted(db.labels().items(), key=lambda kv: runs_by_id.get(kv[0], {}).get("created_at", "")):
        sessions = db.run_sessions(run_id)
        wanted = session_labels(label, [s["session_id"] for s in sessions])
        scored = 0
        for s in sessions:
            actual = wanted.get(s["session_id"])
            if actual is None:
                continue
            report.record(run_id, actual, None, s["verdict"], alerts)
            scored += 1
        run = runs_by_id.get(run_id, {})
        rows.append({"run_id": run_id, "source": run.get("source"), "created_at": run.get("created_at"),
                     "label": label["label"], "category": label.get("category"), "origin": label["origin"],
                     "sessions_scored": scored})
    return report, rows
