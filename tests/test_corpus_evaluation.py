"""Evaluation from labels stored in the results DB (spec 5.3): read-only,
same tally policy as the synthetic and real-capture evaluations."""
from dataclasses import replace

from changeling.dataset.scenarios import build_scenarios
from changeling.evaluation.corpus import evaluate_labeled_runs
from changeling.pipeline import run_pipeline
from changeling.storage.results_db import ResultsDB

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


def test_a_capture_labeled_twice_is_counted_once(tmp_path):
    """Analyzed and labeled in History, then imported from labels.yaml: two
    stored runs of the same flows. The labels.yaml copy is the one counted."""
    with ResultsDB(tmp_path / "r.db") as db:
        by_hand = _store(db, "spoof_sni_host_mismatch")
        imported = _store(db, "spoof_sni_host_mismatch")
        other = _store(db, "benign_honest_curl")
        db.set_label(by_hand.run_id, "spoofed")
        db.set_label(imported.run_id, "spoofed", origin="labels.yaml")
        db.set_label(other.run_id, "benign")
        report, runs = evaluate_labeled_runs(db)
        assert (report.tp, report.tn, report.fp, report.fn) == (1, 1, 0, 0)
        rows = {r["run_id"]: r for r in runs}
        assert rows[by_hand.run_id]["sessions_scored"] == 0 and rows[by_hand.run_id]["duplicate_of"] == imported.run_id
        assert rows[imported.run_id]["sessions_scored"] == 1 and rows[imported.run_id]["duplicate_of"] is None
        assert rows[other.run_id]["duplicate_of"] is None


def test_two_hand_labeled_copies_count_the_earliest(tmp_path):
    with ResultsDB(tmp_path / "r.db") as db:
        first = _store(db, "benign_honest_curl")
        second = _store(db, "benign_honest_curl")
        db.set_label(first.run_id, "benign")
        db.set_label(second.run_id, "benign")
        report, runs = evaluate_labeled_runs(db)
        assert report.tn == 1 and {r["run_id"]: r["duplicate_of"] for r in runs} == {first.run_id: None,
                                                                                    second.run_id: first.run_id}


def test_the_labels_expected_verdict_is_checked(tmp_path):
    with ResultsDB(tmp_path / "r.db") as db:
        out = _store(db, "spoof_sni_host_mismatch")
        verdict = out.results[0].verdict
        wrong = "SUSPICIOUS" if verdict == "FLAGGED" else "FLAGGED"
        db.set_label(out.run_id, "spoofed", origin="labels.yaml", expect=wrong)
        assert db.label(out.run_id)["expect"] == wrong
        report, _ = evaluate_labeled_runs(db)
        assert report.tp == 1 and len(report.verdict_mismatches) == 1
        db.set_label(out.run_id, "spoofed", origin="labels.yaml", expect=verdict)
        assert evaluate_labeled_runs(db)[0].verdict_mismatches == []
