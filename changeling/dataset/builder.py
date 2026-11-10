"""Dataset generation from the results database (feature list section 16).

build -> validate -> clean -> dedupe -> explicit missing values -> seeded,
grouped, label-stratified train/test split -> export (CSV and/or JSONL +
manifest.json).

- Source: the stored runs (results DB, opened read-only is fine). Audit logs
  don't hold the flow record, so they are not a source.
- Rows: one per stored flow, in the spec-15 CSV columns (csv_export.flow_row)
  plus the run id, the ground-truth label columns, the label's category,
  `missing_fields` and `split`.
- Labels: only labeled runs by default (a ground-truth dataset); the label
  applies to the sessions it is about (labels.in_scope_sessions). Flows of a
  labeled run that are OUTSIDE the label's scope (background traffic) carry
  no label, so the default dataset leaves them out (`dropped_out_of_scope`);
  `include_unlabeled` keeps them, blank, with the unlabeled runs.
- Dedupe keeps a flow's earliest stored copy, except that a LABELED copy
  always beats an unlabeled one (a capture analyzed before it was imported
  must not lose its ground truth when unlabeled runs are included).
- Missing values stay blank and are listed in `missing_fields`; nothing is
  imputed.
- Split by GROUP = (run, session): one session's flows never sit on both
  sides, so its shared fingerprints can't leak from train into test. Groups
  are stratified by actual label; within a stratum the order is
  sha256("<seed>:<run>:<group>") and the first round(n * test_fraction)
  groups are test -- at least 1 and at most n - 1 when n >= 2 (small labeled
  strata would otherwise get no test data). A single group goes to train.
- Display/offline data only: `detection/*` never imports this (AST-tested),
  and nothing here feeds a verdict.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from changeling.reporting.csv_export import FLOW_CSV_COLUMNS, LABEL_COLUMNS, _write, flow_row
from changeling.reporting.run_view import build_stored_run_view, session_labels

DATASET_COLUMNS = ("run_id",) + FLOW_CSV_COLUMNS + LABEL_COLUMNS + ("label_category", "missing_fields", "split")
REQUIRED_FIELDS = ("run_id", "flow_id", "protocol", "timestamp")
MISSING_CHECKED = ("ja4t", "ja4", "ja4s", "ja4q", "ja4h", "ja4h2", "ja4x", "sni", "host", "user_agent",
                   "alpn_selected", "http_version", "cert_subject_cn", "source_port", "destination_port")
DEDUPE_KEY = ("flow_id", "ja4t", "ja4", "ja4s", "ja4h", "ja4h2", "ja4q", "ja4x")
FINGERPRINT_ANCHORS = ("ja4t", "ja4", "ja4q")


@dataclass
class DatasetResult:
    rows: list[dict] = field(default_factory=list)
    manifest: dict = field(default_factory=dict)


def _clean(row: dict) -> dict:
    out = {}
    for key, value in row.items():
        if value is None:
            value = ""
        elif isinstance(value, str):
            value = value.strip()
        out[key] = value
    for key in ("sni", "host"):
        out[key] = out[key].lower() if isinstance(out[key], str) else out[key]
    return out


def _split(rows: list[dict], seed: int, test_fraction: float) -> dict:
    groups: dict[str, dict[tuple, list[dict]]] = {}
    for row in rows:
        key = (row["run_id"], row["session_id"] or row["flow_id"])
        groups.setdefault(row["actual_label"], {}).setdefault(key, []).append(row)
    summary = {}
    for label, by_group in sorted(groups.items()):
        order = sorted(by_group, key=lambda g: hashlib.sha256(f"{seed}:{g[0]}:{g[1]}".encode()).hexdigest())
        n_test = 0
        if len(order) > 1 and test_fraction > 0:
            # round, but at least one and never all: small labeled strata
            # (4 sessions x 0.2) would otherwise put nothing in test.
            n_test = min(len(order) - 1, max(1, round(len(order) * test_fraction)))
        test = set(order[:n_test])
        stats = {"train_groups": 0, "test_groups": 0, "train_rows": 0, "test_rows": 0}
        for g in order:
            side = "test" if g in test else "train"
            stats[f"{side}_groups"] += 1
            stats[f"{side}_rows"] += len(by_group[g])
            for row in by_group[g]:
                row["split"] = side
        summary[label] = stats
    return summary


def build_dataset(db, *, include_unlabeled: bool = False, seed: int = 42, test_fraction: float = 0.2) -> DatasetResult:
    """`db`: an open ResultsDB (read-only is enough). Runs oldest first, so
    dedupe keeps a flow's earliest stored copy."""
    if not 0 <= test_fraction <= 0.9:
        raise ValueError("test_fraction must be between 0 and 0.9")
    labels = db.labels()
    runs = [r for r in db.runs() if include_unlabeled or r["run_id"] in labels]
    manifest = {"seed": seed, "test_fraction": test_fraction, "include_unlabeled": include_unlabeled,
                "runs": len(runs), "labeled_runs": sum(r["run_id"] in labels for r in runs),
                "dropped_invalid": 0, "dropped_no_fingerprint": 0, "dropped_duplicates": 0,
                "dropped_out_of_scope": 0,
                "created_at": datetime.now(timezone.utc).isoformat(), "columns": list(DATASET_COLUMNS)}
    rows, seen = [], {}      # dedupe key -> index in rows
    for run in runs:
        label = labels.get(run["run_id"])
        view = build_stored_run_view(db, run["run_id"])
        by_session = session_labels(label, [s.session_id for s in view.sessions])
        for flow in view.flows:                                                   # build
            row = {"run_id": run["run_id"], **flow_row(flow, by_session),
                   "label_category": (label or {}).get("category")}
            if any(row.get(f) in (None, "") for f in REQUIRED_FIELDS):            # validate
                manifest["dropped_invalid"] += 1
                continue
            row = _clean(row)                                                     # clean
            if not any(row[f] for f in FINGERPRINT_ANCHORS):
                manifest["dropped_no_fingerprint"] += 1
                continue
            if not include_unlabeled and not row["actual_label"]:
                manifest["dropped_out_of_scope"] += 1
                continue
            row["missing_fields"] = ";".join(sorted(f for f in MISSING_CHECKED if row[f] == ""))   # missing
            key = tuple(row[f] for f in DEDUPE_KEY)                               # dedupe
            if key in seen:
                manifest["dropped_duplicates"] += 1
                kept = rows[seen[key]]
                if not kept["actual_label"] and row["actual_label"]:
                    rows[seen[key]] = row   # a labeled copy beats an earlier unlabeled analyze of the same flow
                continue
            seen[key] = len(rows)
            rows.append(row)
    manifest["split"] = _split(rows, seed, test_fraction)                         # split
    manifest["rows"] = len(rows)
    return DatasetResult(rows, manifest)


def dataset_to_csv(result: DatasetResult) -> str:
    return _write(DATASET_COLUMNS, result.rows)


def write_dataset(result: DatasetResult, out_dir, formats=("csv", "jsonl")) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    # A format not asked for this time: an older export of it would sit beside
    # a manifest that describes different rows. Only our own two file names.
    for name in ("csv", "jsonl"):
        if name not in formats:
            (out_dir / f"dataset.{name}").unlink(missing_ok=True)
    if "csv" in formats:
        path = out_dir / "dataset.csv"
        path.write_text(dataset_to_csv(result), encoding="utf-8")
        written.append(path)
    if "jsonl" in formats:
        path = out_dir / "dataset.jsonl"
        path.write_text("".join(json.dumps({c: r.get(c) for c in DATASET_COLUMNS}, default=str) + "\n"
                                for r in result.rows), encoding="utf-8")
        written.append(path)
    path = out_dir / "manifest.json"
    path.write_text(json.dumps(result.manifest, indent=2, default=str) + "\n", encoding="utf-8")
    written.append(path)
    return written
