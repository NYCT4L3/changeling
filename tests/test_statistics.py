"""Run statistics (spec 22), computed from a RunView."""

import datetime

from changeling.detection.scoring import ScoringConfig
from changeling.models.flow_fingerprint import FlowFingerprint
from changeling.pipeline import run_pipeline
from changeling.reporting.run_view import build_live_run_view, build_stored_run_view
from changeling.reporting.statistics import compute_statistics
from changeling.storage.results_db import ResultsDB
from tests.test_run_view import NOW, _demo_bundles, _view


def test_statistics_on_demo():
    bundles = _demo_bundles()
    out = run_pipeline(bundles, now=NOW)
    stats = build_live_run_view(out, bundles, ScoringConfig(), created_at=NOW).statistics
    counts = out.verdict_counts()
    for verdict in ("CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED"):
        assert stats["session_verdicts"][verdict] == counts.get(verdict, 0)
    judged = sum(counts.get(v, 0) for v in ("CONSISTENT", "SUSPICIOUS", "FLAGGED"))
    alerts = counts.get("SUSPICIOUS", 0) + counts.get("FLAGGED", 0)
    assert abs(stats["alert_rate"] - alerts / judged) < 1e-9
    assert stats["score"]["max"] == max(r.score.score for r in out.results)
    assert sum(stats["mismatch_distribution"].values()) > 0
    assert "None" not in stats["mismatch_distribution"]
    assert stats["fingerprints"]["seen_before"] is None          # no history DB given
    assert len(stats["fingerprints"]["top_client_hellos"]) <= 5


def test_statistics_empty_run():
    stats = compute_statistics([], [])
    assert stats["session_verdicts"] == {"CONSISTENT": 0, "UNCERTAIN": 0, "SUSPICIOUS": 0, "FLAGGED": 0}
    assert stats["flow_verdicts"] == {} and stats["unattributed_flows"] == 0
    assert stats["score"] == {"mean": None, "median": None, "max": None}
    assert stats["alert_rate"] is None
    assert stats["decryption"] == {"decrypted": 0, "tls_flows": 0, "percent": None}
    assert stats["fingerprints"]["distinct_ja4"] == 0 and stats["fingerprints"]["top_client_hellos"] == []


def test_unattributed_excluded():
    orphan = FlowFingerprint("orphan", "tcp", datetime.datetime(2026, 1, 1), src_ip="10.9.9.9")
    stats = _view([orphan]).statistics
    assert stats["unattributed_flows"] == 1
    assert stats["flow_verdicts"] == {} and stats["mismatch_distribution"] == {}
    assert stats["applicable_checks"] == {}


def test_seen_before_counts_prior_runs(tmp_path):
    t1 = NOW
    t2 = NOW + datetime.timedelta(hours=1)
    bundles = _demo_bundles()
    with ResultsDB(tmp_path / "r.db") as db:
        first = run_pipeline(bundles, results_db=db, now=t1).run_id
        second = run_pipeline(bundles, results_db=db, now=t2).run_id
        s1 = build_stored_run_view(db, first).statistics["fingerprints"]
        s2 = build_stored_run_view(db, second).statistics["fingerprints"]
        assert s1["seen_before"] == 0
        assert s2["seen_before"] == s2["distinct_ja4"] > 0


def test_unattributed_reasons_not_tls_and_midstream():
    plain = FlowFingerprint("plain", "tcp", datetime.datetime(2026, 1, 1), src_ip="10.9.9.9", ja4t="64240_2-4-8-1-3_1460_7")
    mid = FlowFingerprint("mid", "tcp", datetime.datetime(2026, 1, 1), src_ip="10.9.9.8")
    assert _view([plain]).statistics["unattributed_reasons"] == {"not_tls": 1}
    assert _view([mid]).statistics["unattributed_reasons"] == {"midstream": 1}
    assert compute_statistics([], [])["unattributed_reasons"] == {}
