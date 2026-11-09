"""Evaluation from labels stored in the results DB (spec 5.3): read-only,
same tally policy as the synthetic and real-capture evaluations."""
from dataclasses import replace

from crosslayer.dataset.scenarios import build_scenarios
from crosslayer.evaluation.corpus import evaluate_labeled_runs
from crosslayer.pipeline import run_pipeline
from crosslayer.storage.results_db import ResultsDB

SCEN = {s.scenario_id: s for s in build_scenarios()}


def _store(db, *ids):
    bundles = [replace(b, src_ip=f"10.2.{i}.1") for i, sid in enumerate(ids) for b in SCEN[sid].bundles]
    return run_pipeline(bundles, results_db=db)


def test_corpus_eval_counts(tmp_path):
    with ResultsDB(tmp_path / "r.db") as db:
        spoof = _store(db, "spoof_sni_host_mismatch")
        benign = _store(db, "benign_honest_curl")
        _store(db, "spoof_cert_cn_mismatch")                      # unlabeled: ignored
        db.set_label(spoof.run_id, "spoofed", category="sni")
        db.set_label(benign.run_id, "benign")
        report, runs = evaluate_labeled_runs(db)
        assert (report.tp, report.tn, report.fp, report.fn) == (1, 1, 0, 0)
        assert {r["run_id"]: r["sessions_scored"] for r in runs} == {spoof.run_id: 1, benign.run_id: 1}
        assert next(r for r in runs if r["run_id"] == spoof.run_id)["category"] == "sni"
        strict, _ = evaluate_labeled_runs(db, strict=True)
        assert strict.tp == 1                                      # FLAGGED counts under strict too


def test_corpus_eval_scope(tmp_path):
    with ResultsDB(tmp_path / "r.db") as db:
        out = _store(db, "spoof_sni_host_mismatch", "benign_honest_curl")
        spoof_session = next(r.session_id for r in out.results if r.verdict != "CONSISTENT")
        db.set_label(out.run_id, "spoofed", origin="labels.yaml", in_scope_sessions=[spoof_session])
        report, runs = evaluate_labeled_runs(db)
        assert (report.tp, report.fn) == (1, 0) and runs[0]["sessions_scored"] == 1


def test_corpus_eval_needs_no_writes(tmp_path):
    path = tmp_path / "r.db"
    with ResultsDB(path) as db:
        db.set_label(_store(db, "benign_honest_curl").run_id, "benign")
    before = path.read_bytes()
    with ResultsDB(path, read_only=True) as db:
        report, _ = evaluate_labeled_runs(db)
        assert report.tn == 1
    assert path.read_bytes() == before
