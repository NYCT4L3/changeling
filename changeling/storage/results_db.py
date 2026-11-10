"""
Results database -- our own SQLite store of every analysis run.

WHAT IT IS: an append-only record of what the detector saw and decided:
every flow's fingerprints (all layers), every check result with its evidence,
every session verdict and its explanation. One row per flow per run, so the
same client seen across many captures builds up a history.

WHAT IT IS NOT: an input to detection. Nothing in the core decision path
(changeling/detection/consistency.py, scoring.py, spoofing_detector.py,
session_grouping.py, session_scoring.py) imports this module -- the
import-boundary tests enforce that, same as for changeling/reference. Verdicts come
only from a flow agreeing with itself; this database only remembers them.

Why keep it anyway: it is the project's own labelled corpus, built from our
own captures, without buying a fingerprint feed. If the project later adds a
comparison against known fingerprints, `fingerprint_history()` is where that
data comes from -- as optional enrichment, behind the same boundary as
changeling/reference.

Standard library only (sqlite3). Schema version is tracked in PRAGMA
user_version; opening a database with a newer version is refused.

Schema history (migrations are ADDITIVE ONLY -- columns are added, never
dropped or retyped, so a database written by older code keeps every row):
  v1  runs / flows / checks / sessions / drift_events.
  v2  sessions.worst_flow_id, drift_points, session_check_points (how the
      session score was assembled, so reporting/run_view.py can show per-layer
      sub-scores of a stored run exactly instead of re-deriving them), and
      runs.summary, summary_source (the run-level explanation summary).
      Rows stored under v1 keep NULL there; readers show "unavailable".
  v3  new table `labels` (ground truth per run: GUI "Label run" or the
      labeled-capture importer). No column changes. A read-only open of an
      older file has no labels table; the label readers then return nothing.
      Labels are display/evaluation data only -- never a verdict input.
  v4  labels.expect: the exact verdict labels.yaml expects for the capture
      (optional), so the stored-label evaluation lists the same mismatches
      as `evaluate-captures`. NULL for GUI labels and for rows stored under v3.
"""

import json
import sqlite3
from urllib.parse import quote
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional, Union

SCHEMA_VERSION = 4
LABEL_EXPECTATIONS = ("CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED")
LABELS = ("benign", "spoofed", "anomalous", "unknown")
LABEL_ORIGINS = ("gui", "labels.yaml")
MAX_LABEL_CATEGORY = 64
MAX_LABEL_NOTE = 500
FINGERPRINT_COLUMNS = ("ja4t", "ja4", "ja4s", "ja4h", "ja4h2", "ja4q", "ja4x")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id         TEXT PRIMARY KEY,
    created_at     TEXT NOT NULL,
    source         TEXT,
    keylog_used    INTEGER NOT NULL DEFAULT 0,
    flow_count     INTEGER NOT NULL,
    session_count  INTEGER NOT NULL,
    verdict_counts TEXT NOT NULL,
    scoring        TEXT,
    summary        TEXT,
    summary_source TEXT
);
CREATE TABLE IF NOT EXISTS flows (
    run_id              TEXT NOT NULL REFERENCES runs(run_id),
    flow_id             TEXT NOT NULL,
    session_id          TEXT,
    captured_at         TEXT NOT NULL,
    protocol            TEXT NOT NULL,
    src_ip              TEXT,
    dst_ip              TEXT,
    ja4t TEXT, ja4 TEXT, ja4s TEXT, ja4h TEXT, ja4h2 TEXT, ja4q TEXT, ja4x TEXT,
    sni                 TEXT,
    http_host           TEXT,
    user_agent          TEXT,
    alpn_selected       TEXT,
    http_version_family TEXT,
    decrypted           INTEGER NOT NULL DEFAULT 0,
    verdict             TEXT,
    score               REAL,
    bundle              TEXT NOT NULL,
    PRIMARY KEY (run_id, flow_id)
);
CREATE INDEX IF NOT EXISTS flows_ja4 ON flows(ja4);
CREATE INDEX IF NOT EXISTS flows_ja4t ON flows(ja4t);
CREATE INDEX IF NOT EXISTS flows_ja4q ON flows(ja4q);
CREATE INDEX IF NOT EXISTS flows_sni ON flows(sni);
CREATE TABLE IF NOT EXISTS checks (
    run_id      TEXT NOT NULL,
    flow_id     TEXT NOT NULL,
    check_name  TEXT NOT NULL,
    applicable  INTEGER NOT NULL,
    passed      INTEGER NOT NULL,
    severity    TEXT NOT NULL,
    layers      TEXT NOT NULL,
    points      REAL NOT NULL DEFAULT 0,
    detail      TEXT NOT NULL,
    evidence    TEXT NOT NULL,
    PRIMARY KEY (run_id, flow_id, check_name)
);
CREATE TABLE IF NOT EXISTS sessions (
    run_id             TEXT NOT NULL,
    session_id         TEXT NOT NULL,
    src_ip             TEXT,
    verdict            TEXT NOT NULL,
    score              REAL NOT NULL,
    flow_count         INTEGER NOT NULL,
    drift_count        INTEGER NOT NULL,
    failed_checks      TEXT NOT NULL,
    explanation        TEXT,
    explanation_source TEXT,
    worst_flow_id        TEXT,
    drift_points         REAL,
    session_check_points REAL,
    PRIMARY KEY (run_id, session_id)
);
CREATE TABLE IF NOT EXISTS labels (
    run_id            TEXT PRIMARY KEY,
    label             TEXT NOT NULL,
    category          TEXT,
    note              TEXT,
    origin            TEXT NOT NULL,
    capture_name      TEXT,
    pcap_sha256       TEXT,
    in_scope_sessions TEXT,
    labeled_at        TEXT NOT NULL,
    expect            TEXT
);
CREATE INDEX IF NOT EXISTS labels_sha ON labels(pcap_sha256);
CREATE TABLE IF NOT EXISTS drift_events (
    run_id     TEXT NOT NULL,
    session_id TEXT NOT NULL,
    flow_id    TEXT NOT NULL,
    field      TEXT NOT NULL,
    baseline   TEXT,
    observed   TEXT
);
"""


# Columns added after v1: (table, column, type). _migrate adds any that a
# database opened from disk is missing.
_ADDED_COLUMNS = (
    ("sessions", "worst_flow_id", "TEXT"),
    ("sessions", "drift_points", "REAL"),
    ("sessions", "session_check_points", "REAL"),
    ("runs", "summary", "TEXT"),
    ("runs", "summary_source", "TEXT"),
    ("labels", "expect", "TEXT"),
)


def read_only_uri(path) -> str:
    """The SQLite URI that opens the absolute `path` read-only.

    The form SQLite documents for every OS: forward slashes, three of them
    before the path, the drive letter kept on Windows
    (file:///C:/Users/...), and `?`, `#`, `%` and spaces percent-encoded.
    Quoting the plain path string, as this did before, gives
    `file:C%3A%5CUsers...` on Windows, which SQLite reads as a relative file
    name. Written by hand because `PurePath.as_uri` is deprecated from
    Python 3.14; pure (takes any PurePath), so the Windows form is tested on
    Linux."""
    posix = path.as_posix()
    if not posix.startswith("/"):
        posix = "/" + posix            # "C:/Users/..." -> "/C:/Users/..."
    return f"file://{quote(posix, safe='/:')}?mode=ro"


def _utc_iso(now: Optional[datetime]) -> str:
    """The stored form of a timestamp: ISO 8601 in UTC, always "+00:00".
    Stored times are compared and sorted as TEXT (runs ORDER BY created_at,
    "seen in earlier runs"), which is only right when every row uses the same
    offset. A naive `now` is taken as UTC, as everywhere else in the project."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc).isoformat()


def _migrate(conn: sqlite3.Connection) -> None:
    for table, column, kind in _ADDED_COLUMNS:
        present = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in present:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")


def _insert(conn: sqlite3.Connection, table: str, row: dict, replace: bool = False) -> None:
    """INSERT with named columns, so added columns can never shift values."""
    columns = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    verb = "INSERT OR REPLACE" if replace else "INSERT"
    conn.execute(f"{verb} INTO {table} ({columns}) VALUES ({marks})", tuple(row.values()))


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


class ResultsDB:
    """Thin wrapper over one SQLite file. Use as a context manager."""

    def __init__(self, path: Union[str, Path], read_only: bool = False):
        """`read_only=True` (display paths such as the GUI's GETs): the file
        must already exist (sqlite3.OperationalError otherwise), is opened
        with SQLite's mode=ro, and is never created, migrated or written. An
        older-schema file is read as it is: v2 columns are simply absent
        from its rows, so readers use `.get()` for them."""
        self.path = Path(path)
        if read_only:
            self.conn = sqlite3.connect(read_only_uri(self.path.resolve()), uri=True)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        try:
            version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        except sqlite3.DatabaseError:
            self.conn.close()
            raise
        if version > SCHEMA_VERSION:
            self.conn.close()
            raise RuntimeError(f"{self.path} has schema version {version}; this code understands {SCHEMA_VERSION}")
        if read_only:
            return
        self.conn.executescript(_SCHEMA)
        _migrate(self.conn)
        self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "ResultsDB":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---- writing -----------------------------------------------------------

    def record_run(self, bundles: Iterable, results: Iterable, *, source: Optional[str] = None,
                   keylog_used: bool = False, scoring: Any = None, explanations: Iterable = (),
                   now: Optional[datetime] = None, summary: str = "",
                   summary_source: Optional[str] = None) -> str:
        """Store one analysis run in a single transaction and return its run_id.

        `bundles`: every FlowFingerprint of the capture, judged or not (flows
        that couldn't be attributed to a session are stored with NULL verdict
        -- still useful data). `results`: the SessionResults. `explanations`:
        Explanation objects (rule-based or LLM), matched by session_id.
        """
        bundles, results = list(bundles), list(results)
        run_id = uuid.uuid4().hex
        created = _utc_iso(now)
        texts = {e.session_id: e for e in explanations}

        session_of: dict[str, str] = {}
        judgement_of: dict[str, Any] = {}
        for result in results:
            for judgement in result.flow_judgements:
                session_of[judgement.flow_id] = result.session_id
                judgement_of[judgement.flow_id] = judgement

        counts: dict[str, int] = {}
        for result in results:
            counts[result.verdict] = counts.get(result.verdict, 0) + 1

        with self.conn:
            _insert(self.conn, "runs", dict(
                run_id=run_id, created_at=created, source=source, keylog_used=int(keylog_used),
                flow_count=len(bundles), session_count=len(results), verdict_counts=_json(counts),
                scoring=_json(asdict(scoring)) if scoring is not None else None,
                summary=summary or None, summary_source=summary_source))
            for bundle in bundles:
                judgement = judgement_of.get(bundle.flow_id)
                _insert(self.conn, "flows", dict(
                    run_id=run_id, flow_id=bundle.flow_id, session_id=session_of.get(bundle.flow_id),
                    captured_at=bundle.captured_at.isoformat(), protocol=bundle.protocol,
                    src_ip=bundle.src_ip, dst_ip=bundle.dst_ip,
                    **{c: getattr(bundle, c) for c in FINGERPRINT_COLUMNS},
                    sni=bundle.sni, http_host=bundle.http_host_header, user_agent=bundle.user_agent,
                    alpn_selected=bundle.alpn_selected, http_version_family=bundle.http_version_family,
                    decrypted=int(bundle.decrypted),
                    verdict=judgement.verdict if judgement else None,
                    score=judgement.score.score if judgement else None,
                    bundle=_json(bundle.to_dict())), replace=True)
                if judgement is None:
                    continue
                for check in judgement.checks:
                    _insert(self.conn, "checks", dict(
                        run_id=run_id, flow_id=bundle.flow_id, check_name=check.check_name,
                        applicable=int(check.applicable), passed=int(check.passed), severity=check.severity,
                        layers=",".join(check.layers),
                        points=judgement.score.contributions.get(check.check_name, 0),
                        detail=check.detail, evidence=_json(check.evidence)), replace=True)
            for result in results:
                explanation = texts.get(result.session_id)
                src_ip = next((b.src_ip for b in bundles if session_of.get(b.flow_id) == result.session_id), None)
                _insert(self.conn, "sessions", dict(
                    run_id=run_id, session_id=result.session_id, src_ip=src_ip, verdict=result.verdict,
                    score=result.score.score, flow_count=len(result.flow_judgements),
                    drift_count=len(result.drift_events), failed_checks=_json(result.score.failed_checks),
                    explanation=explanation.to_text() if explanation else None,
                    explanation_source=getattr(explanation, "source", None) if explanation else None,
                    worst_flow_id=getattr(result, "worst_flow_id", None),
                    drift_points=getattr(result, "drift_points", None),
                    session_check_points=getattr(result, "session_check_points", None)), replace=True)
                # Session checks share the checks table; flow_id "session:<id>"
                # marks them (they belong to no single flow).
                for check in result.session_checks:
                    _insert(self.conn, "checks", dict(
                        run_id=run_id, flow_id=f"session:{result.session_id}", check_name=check.check_name,
                        applicable=int(check.applicable), passed=int(check.passed), severity=check.severity,
                        layers=",".join(check.layers),
                        points=result.score.contributions.get(check.check_name, 0) if not check.passed else 0,
                        detail=check.detail, evidence=_json(check.evidence)), replace=True)
                for event in result.drift_events:
                    _insert(self.conn, "drift_events", dict(
                        run_id=run_id, session_id=result.session_id, flow_id=event.flow_id,
                        field=event.field_name, baseline=event.baseline_value, observed=event.observed_value))
        return run_id

    # ---- labels (ground truth; display and evaluation only) ------------------

    def set_label(self, run_id: str, label: str, *, category: Optional[str] = None, note: Optional[str] = None,
                  origin: str = "gui", capture_name: Optional[str] = None, pcap_sha256: Optional[str] = None,
                  in_scope_sessions: Optional[list] = None, now: Optional[datetime] = None,
                  expect: Optional[str] = None) -> dict:
        """Give a stored run its actual label (replacing any earlier one).
        `in_scope_sessions`: the session ids the label is about (None = all of
        them). `expect`: the exact verdict the labeler expects (optional; only
        listed as a mismatch by the evaluation, never compared by detection).
        ValueError for an unknown run, label, origin or expectation, or over-long text.
        Never touches runs/sessions/checks: a label cannot change a verdict."""
        if label not in LABELS:
            raise ValueError(f"label must be one of {', '.join(LABELS)}")
        if origin not in LABEL_ORIGINS:
            raise ValueError(f"origin must be one of {', '.join(LABEL_ORIGINS)}")
        if expect is not None and expect not in LABEL_EXPECTATIONS:
            raise ValueError(f"expect must be one of {', '.join(LABEL_EXPECTATIONS)}")
        category = (category or "").strip() or None
        note = (note or "").strip() or None
        if category is not None and len(category) > MAX_LABEL_CATEGORY:
            raise ValueError(f"category is longer than {MAX_LABEL_CATEGORY} characters")
        if note is not None and len(note) > MAX_LABEL_NOTE:
            raise ValueError(f"note is longer than {MAX_LABEL_NOTE} characters")
        if self.run(run_id) is None:
            raise ValueError(f"unknown run {run_id!r}")
        with self.conn:
            _insert(self.conn, "labels", dict(
                run_id=run_id, label=label, category=category, note=note, origin=origin,
                capture_name=capture_name, pcap_sha256=pcap_sha256,
                in_scope_sessions=None if in_scope_sessions is None else _json(list(in_scope_sessions)),
                labeled_at=_utc_iso(now), expect=expect), replace=True)
        return self.label(run_id)

    def remove_label(self, run_id: str) -> bool:
        with self.conn:
            return self.conn.execute("DELETE FROM labels WHERE run_id = ?", (run_id,)).rowcount > 0

    def _has_labels_table(self) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'labels'").fetchone() is not None

    @staticmethod
    def _label_row(row) -> dict:
        data = dict(row)
        scope = data.get("in_scope_sessions")
        data["in_scope_sessions"] = json.loads(scope) if scope is not None else None
        return data

    def label(self, run_id: str) -> Optional[dict]:
        if not self._has_labels_table():
            return None
        row = self.conn.execute("SELECT * FROM labels WHERE run_id = ?", (run_id,)).fetchone()
        return self._label_row(row) if row else None

    def labels(self) -> dict[str, dict]:
        if not self._has_labels_table():
            return {}
        return {r["run_id"]: self._label_row(r) for r in self.conn.execute("SELECT * FROM labels")}

    def run_by_pcap_sha256(self, sha256: str) -> Optional[str]:
        if not self._has_labels_table():
            return None
        row = self.conn.execute("SELECT run_id FROM labels WHERE pcap_sha256 = ? ORDER BY labeled_at LIMIT 1",
                                (sha256,)).fetchone()
        return row["run_id"] if row else None

    # ---- reading (reporting / future enrichment -- never detection) ---------

    def runs(self) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM runs ORDER BY created_at").fetchall()
        return [{**dict(r), "verdict_counts": json.loads(r["verdict_counts"])} for r in rows]

    def run(self, run_id: str) -> Optional[dict]:
        row = self.conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["verdict_counts"] = json.loads(data["verdict_counts"])
        data["scoring"] = json.loads(data["scoring"]) if data["scoring"] else None
        return data

    def latest_run_id(self) -> Optional[str]:
        row = self.conn.execute("SELECT run_id FROM runs ORDER BY created_at DESC, rowid DESC LIMIT 1").fetchone()
        return row["run_id"] if row else None

    def run_flows(self, run_id: str) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM flows WHERE run_id = ? ORDER BY captured_at, flow_id",
                                 (run_id,)).fetchall()
        return [{**dict(r), "bundle": json.loads(r["bundle"])} for r in rows]

    def run_checks(self, run_id: str) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM checks WHERE run_id = ? ORDER BY rowid", (run_id,)).fetchall()
        return [{**dict(r), "layers": tuple(x for x in r["layers"].split(",") if x),
                 "evidence": json.loads(r["evidence"])} for r in rows]

    def run_sessions(self, run_id: str) -> list[dict]:
        """In the order they were recorded (= the pipeline's order)."""
        rows = self.conn.execute("SELECT * FROM sessions WHERE run_id = ? ORDER BY rowid", (run_id,)).fetchall()
        return [{**dict(r), "failed_checks": json.loads(r["failed_checks"])} for r in rows]

    def run_drift_events(self, run_id: str) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM drift_events WHERE run_id = ? ORDER BY rowid", (run_id,)).fetchall()
        return [dict(r) for r in rows]

    def fingerprints_seen_before(self, layer: str, values: Iterable[str], before: str) -> set[str]:
        """Which of `values` appear on `layer` in any run created before
        `before` (ISO 8601). Display only ("seen in earlier runs")."""
        if layer not in FINGERPRINT_COLUMNS:
            raise ValueError(f"unknown fingerprint layer {layer!r}; expected one of {FINGERPRINT_COLUMNS}")
        wanted = sorted({v for v in values if v})
        if not wanted:
            return set()
        marks = ",".join("?" for _ in wanted)
        # created_at is stored as UTC ISO text, so compare in UTC (a naive
        # `before` is taken as UTC), never raw strings in another offset.
        moment = datetime.fromisoformat(before)
        moment = moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)
        rows = self.conn.execute(
            f"SELECT DISTINCT f.{layer} AS v FROM flows f JOIN runs r ON r.run_id = f.run_id "
            f"WHERE r.created_at < ? AND f.{layer} IN ({marks})", (moment.isoformat(), *wanted)).fetchall()
        return {r["v"] for r in rows}

    def fingerprint_history(self, layer: str, fingerprint: str) -> list[dict]:
        """Every stored flow that carried `fingerprint` on `layer` (one of
        FINGERPRINT_COLUMNS), oldest first, with the verdict it received."""
        if layer not in FINGERPRINT_COLUMNS:
            raise ValueError(f"unknown fingerprint layer {layer!r}; expected one of {FINGERPRINT_COLUMNS}")
        rows = self.conn.execute(
            f"SELECT run_id, flow_id, captured_at, src_ip, dst_ip, sni, verdict, score FROM flows "
            f"WHERE {layer} = ? ORDER BY captured_at", (fingerprint,)).fetchall()
        return [dict(r) for r in rows]

    def run_verdict_mix(self) -> list[dict]:
        """Per run, oldest first: id, time, source and its session verdict
        counts (History's "verdicts across runs" chart)."""
        return [{k: r[k] for k in ("run_id", "created_at", "source", "verdict_counts")} for r in self.runs()]

    def verdict_totals(self) -> dict[str, int]:
        rows = self.conn.execute("SELECT verdict, COUNT(*) AS n FROM sessions GROUP BY verdict").fetchall()
        return {r["verdict"]: r["n"] for r in rows}

    def failed_check_totals(self) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT check_name, COUNT(*) AS n FROM checks WHERE applicable = 1 AND passed = 0 "
            "GROUP BY check_name ORDER BY n DESC").fetchall()
        return {r["check_name"]: r["n"] for r in rows}
