"""Results database: stores everything, and stays out of the decision path."""

import ast
import datetime
from pathlib import Path

import pytest

from changeling.dataset.scenarios import build_scenarios
from changeling.detection.session_grouping import group_into_sessions
from changeling.detection.session_scoring import analyze_session
from changeling.models.flow_fingerprint import FlowFingerprint
from changeling.pipeline import run_pipeline
from changeling.storage.results_db import SCHEMA_VERSION, ResultsDB

ROOT = Path(__file__).resolve().parent.parent


def _bundles():
    scenario = next(s for s in build_scenarios() if s.scenario_id == "spoof_sni_host_mismatch")
    unattributed = FlowFingerprint("orphan", "tcp", datetime.datetime(2026, 1, 1), src_ip="10.9.9.9")
    return list(scenario.bundles) + [unattributed]


def test_run_is_stored_with_flows_checks_and_sessions(tmp_path):
    with ResultsDB(tmp_path / "r.db") as db:
        out = run_pipeline(_bundles(), results_db=db, source="unit")
        assert out.run_id
        rows = db.conn.execute("SELECT flow_id, session_id, verdict FROM flows ORDER BY flow_id").fetchall()
        assert [tuple(r) for r in rows] == [("e1", out.results[0].session_id, "FLAGGED"), ("orphan", None, None)]
        failed = db.conn.execute("SELECT check_name, points FROM checks WHERE passed = 0").fetchall()
        assert [tuple(r) for r in failed] == [("sni_matches_host_header", 40.0)]
        assert db.verdict_totals() == {"FLAGGED": 1}
        assert db.failed_check_totals() == {"sni_matches_host_header": 1}


def test_fingerprint_history_accumulates_across_runs(tmp_path):
    with ResultsDB(tmp_path / "r.db") as db:
        for _ in range(3):
            run_pipeline(_bundles(), results_db=db)
        ja4 = _bundles()[0].ja4
        history = db.fingerprint_history("ja4", ja4)
        assert len(history) == 3 and {h["verdict"] for h in history} == {"FLAGGED"}
        with pytest.raises(ValueError):
            db.fingerprint_history("sni; DROP TABLE flows", "x")


def test_newer_schema_is_refused(tmp_path):
    path = tmp_path / "r.db"
    ResultsDB(path).close()
    import sqlite3
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(RuntimeError):
        ResultsDB(path)


def test_storing_results_never_changes_verdicts(tmp_path):
    plain = [analyze_session(s).verdict for s in group_into_sessions(_bundles())]
    with ResultsDB(tmp_path / "r.db") as db:
        stored = [r.verdict for r in run_pipeline(_bundles(), results_db=db).results]
    assert plain == stored


def test_core_detection_path_never_imports_storage_or_reference():
    core = ["consistency.py", "scoring.py", "spoofing_detector.py", "session_grouping.py", "session_scoring.py"]
    from tests.import_scan import imports_any

    for name in core:
        found = imports_any(ROOT / "changeling" / "detection" / name,
                            ["changeling.storage", "changeling.reference", "changeling.explanation"])
        assert not found, (name, found)



# ---- GUI M1: schema v2 (additive migration) + readers -----------------------

# The schema exactly as schema version 1 shipped it (frozen copy; do not edit).
V1_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id         TEXT PRIMARY KEY,
    created_at     TEXT NOT NULL,
    source         TEXT,
    keylog_used    INTEGER NOT NULL DEFAULT 0,
    flow_count     INTEGER NOT NULL,
    session_count  INTEGER NOT NULL,
    verdict_counts TEXT NOT NULL,
    scoring        TEXT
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
    PRIMARY KEY (run_id, session_id)
);
CREATE TABLE IF NOT EXISTS drift_events (
    run_id     TEXT NOT NULL,
    session_id TEXT NOT NULL,
    flow_id    TEXT NOT NULL,
    field      TEXT NOT NULL,
    baseline   TEXT,
    observed   TEXT
);
"""


def make_v1_db(path):
    """A database as today's v1 code wrote it: one run, one session."""
    import sqlite3
    conn = sqlite3.connect(path)
    conn.executescript(V1_SCHEMA)
    conn.execute("INSERT INTO runs VALUES ('oldrun','2026-01-01T00:00:00+00:00','old',0,1,1,'{\"FLAGGED\": 1}',NULL)")
    conn.execute("INSERT INTO sessions VALUES ('oldrun','s1','10.0.0.1','FLAGGED',40,1,0,'[]',NULL,NULL)")
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()


def test_v1_database_migrates_in_place(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    make_v1_db(path)
    with ResultsDB(path) as db:
        assert db.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        row = db.conn.execute("SELECT * FROM sessions WHERE run_id='oldrun'").fetchone()
        assert row["verdict"] == "FLAGGED"
        assert row["worst_flow_id"] is None and row["drift_points"] is None and row["session_check_points"] is None
        assert db.run("oldrun")["summary"] is None
    with ResultsDB(path) as db:  # reopening a migrated DB is a no-op
        assert len(db.runs()) == 1


def test_record_run_stores_score_parts_and_summary(tmp_path):
    scenario = next(s for s in build_scenarios() if s.scenario_id == "spoof_ua_and_ja4h2_drift")
    with ResultsDB(tmp_path / "r.db") as db:
        results = [analyze_session(s) for s in group_into_sessions(list(scenario.bundles))]
        run_id = db.record_run(scenario.bundles, results, summary="S", summary_source="llm")
        rows = {r["session_id"]: r for r in db.run_sessions(run_id)}
        for result in results:
            row = rows[result.session_id]
            assert row["worst_flow_id"] == result.worst_flow_id
            assert row["drift_points"] == result.drift_points
            assert row["session_check_points"] == result.session_check_points
        assert db.run(run_id)["summary"] == "S" and db.run(run_id)["summary_source"] == "llm"
        assert db.latest_run_id() == run_id


def test_run_readers_round_trip(tmp_path):
    with ResultsDB(tmp_path / "r.db") as db:
        out = run_pipeline(_bundles(), results_db=db)
        flows = db.run_flows(out.run_id)
        assert [f["flow_id"] for f in flows] == ["orphan", "e1"]   # by captured_at (orphan is 2026-01-01)
        assert isinstance(flows[0]["bundle"], dict)
        checks = db.run_checks(out.run_id)
        assert checks and all(isinstance(c["layers"], tuple) for c in checks)
        assert isinstance(checks[0]["evidence"], dict)
        sessions = db.run_sessions(out.run_id)
        assert isinstance(sessions[0]["failed_checks"], list)
        assert db.run_drift_events(out.run_id) == []
        assert db.run("nope") is None


def test_fingerprints_seen_before(tmp_path):
    t1 = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    t2 = datetime.datetime(2026, 1, 2, tzinfo=datetime.timezone.utc)
    ja4 = _bundles()[0].ja4
    with ResultsDB(tmp_path / "r.db") as db:
        run_pipeline(_bundles(), results_db=db, now=t1)
        run_pipeline(_bundles(), results_db=db, now=t2)
        assert db.fingerprints_seen_before("ja4", [ja4, "nope"], before=t2.isoformat()) == {ja4}
        assert db.fingerprints_seen_before("ja4", [ja4], before=t1.isoformat()) == set()
        with pytest.raises(ValueError):
            db.fingerprints_seen_before("sni", [ja4], before=t2.isoformat())


def test_read_only_never_creates_or_migrates(tmp_path):
    import sqlite3
    missing = tmp_path / "none.db"
    with pytest.raises(sqlite3.OperationalError):
        ResultsDB(missing, read_only=True)
    assert not missing.exists()
    path = tmp_path / "v1.db"
    make_v1_db(path)
    before = path.read_bytes()
    with ResultsDB(path, read_only=True) as db:
        assert len(db.runs()) == 1
    assert path.read_bytes() == before


def test_read_only_refuses_newer_schema(tmp_path):
    import sqlite3
    path = tmp_path / "new.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError):
        ResultsDB(path, read_only=True)


# ---- GUI M4: labels table (schema v3) -----------------------------------------

def _stored(tmp_path):
    db = ResultsDB(tmp_path / "r.db")
    out = run_pipeline(_bundles(), results_db=db)
    return db, out


def test_label_roundtrip(tmp_path):
    db, out = _stored(tmp_path)
    with db:
        assert db.label(out.run_id) is None and db.labels() == {}
        row = db.set_label(out.run_id, "spoofed", category="sni-host", note="built by hand")
        assert row["label"] == "spoofed" and row["origin"] == "gui" and row["in_scope_sessions"] is None
        db.set_label(out.run_id, "benign")
        assert db.label(out.run_id)["label"] == "benign" and db.label(out.run_id)["category"] is None
        assert set(db.labels()) == {out.run_id}
        assert db.remove_label(out.run_id) is True
        assert db.remove_label(out.run_id) is False
        assert db.label(out.run_id) is None


def test_label_scope_and_sha_lookup(tmp_path):
    db, out = _stored(tmp_path)
    with db:
        sid = out.results[0].session_id
        db.set_label(out.run_id, "spoofed", origin="labels.yaml", capture_name="cap", pcap_sha256="ab" * 32,
                     in_scope_sessions=[sid])
        assert db.label(out.run_id)["in_scope_sessions"] == [sid]
        assert db.run_by_pcap_sha256("ab" * 32) == out.run_id
        assert db.run_by_pcap_sha256("cd" * 32) is None


@pytest.mark.parametrize("kwargs", [
    dict(run_id="nope", label="benign"), dict(label="evil"), dict(label="benign", category="x" * 65),
    dict(label="benign", note="x" * 501), dict(label="benign", origin="hacker")])
def test_label_rejects(tmp_path, kwargs):
    db, out = _stored(tmp_path)
    with db:
        run_id = kwargs.pop("run_id", out.run_id)
        with pytest.raises(ValueError):
            db.set_label(run_id, **kwargs)
        assert db.labels() == {}


def make_v2_db(path):
    """A database as M1-M3 (schema v2) code wrote it: a run, no labels table."""
    import sqlite3
    with ResultsDB(path) as db:
        run_pipeline(_bundles(), results_db=db)
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE labels")
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()


def test_v2_db_read_only_has_no_labels(tmp_path):
    path = tmp_path / "v2.db"
    make_v2_db(path)
    before = path.read_bytes()
    with ResultsDB(path, read_only=True) as db:
        assert db.labels() == {}
        run_id = db.latest_run_id()
        assert db.label(run_id) is None
        assert db.run_by_pcap_sha256("ab" * 32) is None
    assert path.read_bytes() == before
    with ResultsDB(path) as db:     # read-write: migrated to the current schema, rows kept
        assert db.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert db.latest_run_id() == run_id
        db.set_label(run_id, "benign")


def test_labels_never_change_verdicts(tmp_path):
    db, out = _stored(tmp_path)
    with db:
        before = [(s["session_id"], s["verdict"], s["score"]) for s in db.run_sessions(out.run_id)]
        db.set_label(out.run_id, "benign")
        assert [(s["session_id"], s["verdict"], s["score"]) for s in db.run_sessions(out.run_id)] == before


def test_fingerprints_seen_before_non_utc_now(tmp_path):
    t = datetime.datetime(2026, 11, 6, 10, 0, tzinfo=datetime.timezone.utc)
    with ResultsDB(tmp_path / "r.db") as db:
        run_pipeline(_bundles(), results_db=db, now=t)
        ja4 = _bundles()[0].ja4
        # 14:00+05:00 is 09:00 UTC: BEFORE the 10:00 UTC run, so not "seen before"
        assert db.fingerprints_seen_before("ja4", [ja4], before="2026-11-06T14:00:00+05:00") == set()
        assert db.fingerprints_seen_before("ja4", [ja4], before="2026-11-06T16:00:00+05:00") == {ja4}
        assert db.fingerprints_seen_before("ja4", [ja4], before="2026-11-06T11:00:00") == {ja4}   # naive = UTC


# ---- schema v4: labels.expect; stored times are always UTC ----

def _one_run(db, **kw):
    from changeling.dataset.scenarios import build_scenarios
    from changeling.pipeline import run_pipeline

    return run_pipeline(list(build_scenarios()[0].bundles), results_db=db, **kw).run_id


def test_label_expectation_is_stored_and_validated(tmp_path):
    import pytest

    from changeling.storage.results_db import SCHEMA_VERSION, ResultsDB

    assert SCHEMA_VERSION == 4
    with ResultsDB(tmp_path / "r.db") as db:
        run_id = _one_run(db)
        assert db.set_label(run_id, "spoofed", expect="FLAGGED")["expect"] == "FLAGGED"
        assert db.set_label(run_id, "spoofed")["expect"] is None
        with pytest.raises(ValueError, match="expect must be one of"):
            db.set_label(run_id, "spoofed", expect="BAD")


def test_a_v3_database_gains_the_expect_column_and_keeps_its_labels(tmp_path):
    import sqlite3

    from changeling.storage.results_db import ResultsDB

    path = tmp_path / "r.db"
    with ResultsDB(path) as db:
        run_id = _one_run(db)
        db.set_label(run_id, "benign", note="kept")
    conn = sqlite3.connect(path)           # make it a v3 file: no expect column, user_version 3
    conn.execute("ALTER TABLE labels DROP COLUMN expect")
    conn.execute("PRAGMA user_version = 3")
    conn.commit()
    conn.close()
    with ResultsDB(path, read_only=True) as old:        # read-only: not migrated, still readable
        assert old.label(run_id)["note"] == "kept" and old.label(run_id).get("expect") is None
    with ResultsDB(path) as db:                         # read-write: migrated in place, additive
        assert db.label(run_id)["note"] == "kept" and db.label(run_id)["expect"] is None
        assert db.set_label(run_id, "benign", expect="CONSISTENT")["expect"] == "CONSISTENT"
    assert sqlite3.connect(path).execute("PRAGMA user_version").fetchone()[0] == 4


def test_stored_times_are_utc_whatever_offset_now_has(tmp_path):
    from datetime import datetime, timedelta, timezone

    from changeling.storage.results_db import ResultsDB

    plus5 = datetime(2026, 11, 10, 14, 0, tzinfo=timezone(timedelta(hours=5)))
    with ResultsDB(tmp_path / "r.db") as db:
        late = _one_run(db, now=plus5)                                  # 09:00 UTC
        early = _one_run(db, now=datetime(2026, 11, 10, 8, 30, tzinfo=timezone.utc))
        assert db.run(late)["created_at"] == "2026-11-10T09:00:00+00:00"
        assert [r["run_id"] for r in db.runs()] == [early, late]         # text order == time order
        assert db.set_label(late, "benign", now=plus5)["labeled_at"] == "2026-11-10T09:00:00+00:00"


def test_read_only_uri_is_right_for_windows_and_odd_names(tmp_path):
    from pathlib import PurePosixPath, PureWindowsPath

    from changeling.storage.results_db import ResultsDB, read_only_uri

    assert read_only_uri(PureWindowsPath(r"C:\Users\Zoë K\AppData\Local\changeling\results.db")) == \
        "file:///C:/Users/Zo%C3%AB%20K/AppData/Local/changeling/results.db?mode=ro"
    assert read_only_uri(PurePosixPath("/home/u/a b/r?x#y.db")) == "file:///home/u/a%20b/r%3Fx%23y.db?mode=ro"
    odd = tmp_path / "a b#c?d %41" / "r ö.db"         # really opened, read-only, never created
    odd.parent.mkdir()
    with ResultsDB(odd) as db:
        run_id = _one_run(db)
    with ResultsDB(odd, read_only=True) as db:
        assert db.latest_run_id() == run_id
    import pytest, sqlite3
    with pytest.raises(sqlite3.OperationalError):
        ResultsDB(tmp_path / "missing.db", read_only=True)
    assert not (tmp_path / "missing.db").exists()
