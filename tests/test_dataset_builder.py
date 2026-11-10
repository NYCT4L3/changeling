"""Dataset generation from the results DB (spec 16): build -> validate ->
clean -> dedupe -> explicit missing values -> seeded, grouped, label-
stratified split -> CSV / JSONL export."""
import csv
import datetime
import io
import json
from dataclasses import replace

import pytest

from changeling.dataset.builder import DATASET_COLUMNS, build_dataset, dataset_to_csv, write_dataset
from changeling.dataset.scenarios import build_scenarios
from changeling.models.flow_fingerprint import FlowFingerprint
from changeling.pipeline import run_pipeline
from changeling.storage.results_db import ResultsDB

SCEN = {s.scenario_id: s for s in build_scenarios()}
SPOOFS = ["spoof_sni_host_mismatch", "spoof_alpn_http_mismatch", "spoof_cert_cn_mismatch", "spoof_ua_drift",
          "spoof_legacy_tls_browser_ua"]
BENIGN = ["benign_chrome_http1", "benign_firefox_h2_cert", "benign_honest_curl", "benign_safari_on_mac"]
INJECT = "=cmd|' /c calc'!a0"   # lowercase: the clean step lowercases SNI


def _bundles(ids, net, sni=None):
    out = []
    for i, sid in enumerate(ids):
        for b in SCEN[sid].bundles:
            b = replace(b, src_ip=f"10.{net}.{i}.1", flow_id=f"{net}-{b.flow_id}")
            if sni and i == 0:
                b = replace(b, sni=sni)
            out.append(b)
    return out


@pytest.fixture
def corpus(tmp_path):
    path = tmp_path / "r.db"
    with ResultsDB(path) as db:
        t = datetime.datetime(2026, 11, 6, 10, tzinfo=datetime.timezone.utc)
        spoof = run_pipeline(_bundles(SPOOFS, 1, sni=INJECT), results_db=db, now=t).run_id
        orphan = FlowFingerprint("orphan", "tcp", datetime.datetime(2026, 1, 1), src_ip="10.9.9.9")
        benign = run_pipeline(_bundles(BENIGN, 2) + [orphan], results_db=db, now=t + datetime.timedelta(minutes=1)).run_id
        run_pipeline(_bundles(["spoof_cert_cn_mismatch"], 3), results_db=db, now=t + datetime.timedelta(minutes=2))
        again = run_pipeline(_bundles(SPOOFS, 1, sni=INJECT), results_db=db, now=t + datetime.timedelta(minutes=3)).run_id
        anomalous = run_pipeline(_bundles(["anomalous_self_signed_cert"], 4), results_db=db,
                                 now=t + datetime.timedelta(minutes=4)).run_id
        db.set_label(spoof, "spoofed", category="hand-made")
        db.set_label(again, "spoofed")
        db.set_label(benign, "benign")
        db.set_label(anomalous, "anomalous")
    return path, {"spoof": spoof, "benign": benign, "again": again, "anomalous": anomalous}


def _build(path, **kw):
    with ResultsDB(path, read_only=True) as db:
        return build_dataset(db, **kw)


def test_build_counts_and_columns(corpus):
    path, ids = corpus
    result = _build(path)
    m = result.manifest
    assert m["labeled_runs"] == 4 and m["runs"] == 4                     # unlabeled run left out
    assert m["dropped_no_fingerprint"] == 1                              # the orphan flow
    assert m["dropped_invalid"] == 0
    assert m["rows"] == len(result.rows) and m["seed"] == 42 and m["test_fraction"] == 0.2
    header = next(csv.reader(io.StringIO(dataset_to_csv(result))))
    assert tuple(header) == DATASET_COLUMNS
    assert {r["actual_label"] for r in result.rows} == {"spoofed", "benign", "anomalous"}
    assert next(r for r in result.rows if r["run_id"] == ids["spoof"])["label_category"] == "hand-made"
    assert _build(path, include_unlabeled=True).manifest["runs"] == 5


def test_dedupe_keeps_earliest(corpus):
    path, ids = corpus
    result = _build(path)
    assert result.manifest["dropped_duplicates"] > 0
    assert all(r["run_id"] != ids["again"] for r in result.rows)
    assert len({(r["flow_id"], r["ja4"], r["ja4t"]) for r in result.rows}) == len(result.rows)


def test_missing_fields_blank_not_imputed(corpus):
    path, _ = corpus
    row = next(r for r in _build(path).rows if r["host"] == "")
    assert "host" in row["missing_fields"].split(";")
    assert row["missing_fields"] == ";".join(sorted(row["missing_fields"].split(";")))
    full = [r for r in _build(path).rows if r["ja4"]]
    assert all("ja4" not in r["missing_fields"].split(";") for r in full)


def _groups(rows):
    by = {}
    for r in rows:
        by.setdefault((r["run_id"], r["session_id"] or r["flow_id"]), set()).add(r["split"])
    return by


def test_split_is_seeded_and_grouped(corpus):
    path, _ = corpus
    a, b = _build(path), _build(path)
    assert [r["split"] for r in a.rows] == [r["split"] for r in b.rows]
    assert all(len(s) == 1 for s in _groups(a.rows).values())          # no session on both sides
    assert {r["split"] for r in a.rows} == {"train", "test"}
    splits = {tuple(r["split"] for r in _build(path, seed=s).rows) for s in range(1, 40)}
    assert len(splits) > 1
    assert a.manifest["split"]["spoofed"]["test_groups"] == 1             # round(5 * 0.2)


def test_split_single_group_stratum(corpus):
    path, _ = corpus
    result = _build(path)
    assert result.manifest["split"]["anomalous"] == {"train_groups": 1, "test_groups": 0,
                                                     "train_rows": result.manifest["split"]["anomalous"]["train_rows"],
                                                     "test_rows": 0}
    assert all(r["split"] == "train" for r in result.rows if r["actual_label"] == "anomalous")


def test_dataset_csv_injection_guard(corpus, tmp_path):
    path, _ = corpus
    result = _build(path)
    out = write_dataset(result, tmp_path / "ds")
    assert sorted(p.name for p in out) == ["dataset.csv", "dataset.jsonl", "manifest.json"]
    text = (tmp_path / "ds/dataset.csv").read_text()
    assert "'" + INJECT in text and "\n" + INJECT not in text and "," + INJECT not in text
    rows = [json.loads(line) for line in (tmp_path / "ds/dataset.jsonl").read_text().splitlines()]
    assert INJECT in {r["sni"] for r in rows}
    manifest = json.loads((tmp_path / "ds/manifest.json").read_text())
    assert manifest["rows"] == len(rows)
    assert write_dataset(result, tmp_path / "only", formats=("csv",))[0].name == "dataset.csv"


def test_build_dataset_read_only(corpus):
    path, _ = corpus
    before = path.read_bytes()
    _build(path)
    assert path.read_bytes() == before


def test_empty_corpus_gives_empty_dataset(tmp_path):
    with ResultsDB(tmp_path / "e.db") as db:
        result = build_dataset(db)
    assert result.rows == [] and result.manifest["rows"] == 0 and result.manifest["split"] == {}


def test_cli_build_dataset(corpus, tmp_path, capsys):
    from changeling.cli import main

    path, _ = corpus
    out = tmp_path / "out"
    assert main(["build-dataset", "--db", str(path), "-o", str(out), "--seed", "7", "--format", "jsonl"]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["dataset.jsonl", "manifest.json"]
    assert json.loads((out / "manifest.json").read_text())["seed"] == 7
    assert "rows" in capsys.readouterr().out
    assert main(["build-dataset", "--db", str(tmp_path / "none.db"), "-o", str(out)]) == 2
    assert not (tmp_path / "none.db").exists()
    assert main(["build-dataset", "--db", str(path), "-o", str(out), "--test-fraction", "1.5"]) == 2


def test_small_strata_still_get_a_test_group():
    """Found on the real corpus: 4 sessions per label x 0.2 floored to 0, so
    no labeled session reached the test set. >= 2 groups -> at least 1 test
    group (never all of them); test_fraction 0 -> none."""
    from changeling.dataset.builder import _split

    def rows(n, label):
        return [{"run_id": "r", "session_id": f"{label}{i}", "flow_id": f"f{label}{i}", "actual_label": label}
                for i in range(n)]
    for n, expected in ((2, 1), (4, 1), (5, 1), (8, 2), (10, 2)):
        summary = _split(rows(n, "x"), 42, 0.2)
        assert summary["x"]["test_groups"] == expected, n
    assert _split(rows(4, "x"), 42, 0.0)["x"]["test_groups"] == 0
    assert _split(rows(3, "x"), 42, 0.9)["x"]["train_groups"] == 1      # never everything in test


def test_include_unlabeled_keeps_the_labeled_copy(tmp_path):
    """Review finding: an older unlabeled analyze of the same flows won the
    dedupe, so include_unlabeled erased the ground truth."""
    path = tmp_path / "r.db"
    t = datetime.datetime(2026, 11, 6, 10, tzinfo=datetime.timezone.utc)
    with ResultsDB(path) as db:
        run_pipeline(_bundles(SPOOFS, 1), results_db=db, now=t)                         # plain analyze, unlabeled
        later = run_pipeline(_bundles(SPOOFS, 1), results_db=db, now=t + datetime.timedelta(hours=1)).run_id
        db.set_label(later, "spoofed")
    labeled_only = _build(path)
    both = _build(path, include_unlabeled=True)
    assert {r["actual_label"] for r in labeled_only.rows} == {"spoofed"}
    assert [r["actual_label"] for r in both.rows] == [r["actual_label"] for r in labeled_only.rows]
    assert {r["run_id"] for r in both.rows} == {later}


def test_labeled_only_dataset_has_no_blank_label_rows(tmp_path):
    """Flows of a labeled run that are outside the label's scope (background
    traffic) carry no label: a ground-truth dataset leaves them out."""
    path = tmp_path / "r.db"
    with ResultsDB(path) as db:
        out = run_pipeline(_bundles(["spoof_sni_host_mismatch", "benign_honest_curl"], 1), results_db=db)
        spoof_session = next(r.session_id for r in out.results if r.verdict != "CONSISTENT")
        db.set_label(out.run_id, "spoofed", origin="labels.yaml", in_scope_sessions=[spoof_session])
    labeled = _build(path)
    assert labeled.rows and all(r["actual_label"] == "spoofed" for r in labeled.rows)
    assert labeled.manifest["dropped_out_of_scope"] >= 1
    everything = _build(path, include_unlabeled=True)
    assert any(r["actual_label"] == "" for r in everything.rows)
    assert everything.manifest["dropped_out_of_scope"] == 0
    assert len(everything.rows) == len(labeled.rows) + labeled.manifest["dropped_out_of_scope"]


def test_writing_one_format_removes_a_stale_export_of_the_other(corpus, tmp_path):
    path, _ = corpus
    out = tmp_path / "out"
    write_dataset(_build(path), out)
    assert sorted(p.name for p in out.iterdir()) == ["dataset.csv", "dataset.jsonl", "manifest.json"]
    (out / "notes.txt").write_text("mine")
    write_dataset(_build(path, seed=7), out, formats=("csv",))
    assert sorted(p.name for p in out.iterdir()) == ["dataset.csv", "manifest.json", "notes.txt"]
