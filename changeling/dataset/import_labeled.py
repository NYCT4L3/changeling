"""Import the labeled real captures into the results database (spec 5.4).

`evaluate-captures` never writes the DB, so the corpus has no ground truth
by itself. This importer analyzes every capture listed in
`captures/labels.yaml` (with its key log) through the normal pipeline,
stores the run, and stores the capture's label with it (`labels` table,
origin "labels.yaml").

- labels.yaml stays the single source of truth: a capture already imported
  (same pcap sha256) is NOT re-scored or stored again, but it is re-loaded
  so its stored label AND in-scope sessions are refreshed from the file
  (category, targets, scope or key log may have changed).
- A run stored by an earlier import whose label was never written is adopted
  (labeled now), not stored a second time.
- A capture that fails to load is that capture's "error" outcome; the rest
  of the import continues.
- The label is about the in-scope sessions only, chosen exactly as
  `evaluate-captures` chooses them (`real_captures.session_in_scope`), so
  the stored tally equals the re-analysis tally.
- Explanations are the rule-based ones (no LLM): an import is bulk work.
- Writes the DB, so it is NOT part of changeling/evaluation (which never writes);
  `detection/*` never imports this module (AST-tested).
"""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from changeling.detection.scoring import ScoringConfig
from changeling.detection.session_grouping import group_into_sessions
from changeling.evaluation.real_captures import CaptureLabel, LoadedCapture, _load_capture, session_in_scope
from changeling.storage.results_db import MAX_LABEL_NOTE

_TIMESTAMP_SUFFIX = re.compile(r"-\d{8}-\d{6}$")


@dataclass
class ImportOutcome:
    name: str
    status: str                      # "imported" | "refreshed" | "error"
    run_id: Optional[str] = None
    sessions: int = 0
    in_scope_sessions: int = 0
    error: Optional[str] = None


def pcap_sha256(path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _category(label: CaptureLabel) -> str:
    """The capture-script preset, e.g. "spoof-chrome-macos-ua-20261104-120147" -> "spoof-chrome-macos-ua"."""
    return _TIMESTAMP_SUFFIX.sub("", label.name)[:64]


def _store_label(db, run_id: str, label: CaptureLabel, sha: str, in_scope: list[str]) -> None:
    db.set_label(run_id, label.category, category=_category(label), note=(label.note or "")[:MAX_LABEL_NOTE],
                 origin="labels.yaml", capture_name=label.name, pcap_sha256=sha, in_scope_sessions=in_scope,
                 expect=label.expect)


def _orphaned_import(db, label: CaptureLabel, bundles) -> Optional[str]:
    """A run this importer stored for the same capture whose label was never
    written (the process died, or the label write failed, between the two
    steps): unlabeled, named after the capture, with exactly this capture's
    flows. Re-importing adopts it instead of storing the capture a second
    time (the pcap hash lives in the labels row, so it cannot find such a run)."""
    wanted = {b.flow_id for b in bundles}
    labeled = db.labels()
    for run in reversed(db.runs()):
        if run["run_id"] in labeled or run.get("source") != label.name:
            continue
        if {f["flow_id"] for f in db.run_flows(run["run_id"])} == wanted:
            return run["run_id"]
    return None


def import_labeled_captures(labels: list[CaptureLabel], db, *, scoring: ScoringConfig, audit_path=None,
                            progress: Optional[Callable[[str], None]] = None,
                            loader: Callable[[CaptureLabel], LoadedCapture] = _load_capture) -> list[ImportOutcome]:
    """`db`: an open read-write ResultsDB. One outcome per label, in order;
    a missing pcap or key log is an "error" outcome, never an exception."""
    from changeling.pipeline import run_pipeline

    outcomes = []
    for label in labels:
        outcome = ImportOutcome(label.name, "error")
        outcomes.append(outcome)
        if progress is not None:
            progress(f"import {label.name}")
        if not label.pcap.is_file():
            outcome.error = f"capture file not found: {label.pcap}"
            continue
        if label.keylog is not None and not label.keylog.is_file():
            outcome.error = f"key log not found: {label.keylog}"
            continue
        sha = pcap_sha256(label.pcap)
        try:
            loaded = loader(label)
        except Exception as exc:   # a corrupt capture is this capture's error, not the whole import's
            outcome.error = f"could not load the capture: {type(exc).__name__}: {exc}"
            continue
        sessions = group_into_sessions(loaded.bundles)
        in_scope = [s.session_id for s in sessions if session_in_scope(s.flows, label, loaded.owned_flow_ids)]
        existing = db.run_by_pcap_sha256(sha) or _orphaned_import(db, label, loaded.bundles)
        if existing is not None:
            # Same capture: keep the stored verdicts (never re-scored), but the
            # label AND its scope follow labels.yaml (targets/scope/key log may
            # have changed). Session ids are deterministic, so they match.
            _store_label(db, existing, label, sha, in_scope)
            outcome.status, outcome.run_id = "refreshed", existing
            outcome.sessions = len(db.run_sessions(existing))
            outcome.in_scope_sessions = len(in_scope)
            continue
        out = run_pipeline(loaded.bundles, audit_path=audit_path, scoring=scoring, results_db=db,
                           source=label.name, keylog_used=label.keylog is not None or any(b.decrypted for b in loaded.bundles),
                           progress=progress)
        _store_label(db, out.run_id, label, sha, in_scope)
        outcome.status, outcome.run_id = "imported", out.run_id
        outcome.sessions, outcome.in_scope_sessions = len(out.results), len(in_scope)
    return outcomes
