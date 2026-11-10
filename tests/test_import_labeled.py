"""Importer of labeled real captures (spec 5.4): analyze each capture in
labels.yaml, store the run in the results DB WITH its label."""
import hashlib
import shutil
from pathlib import Path

import pytest

from changeling.dataset.import_labeled import import_labeled_captures, pcap_sha256
from changeling.dataset.scenarios import build_scenarios
from changeling.detection.scoring import ScoringConfig
from changeling.detection.session_grouping import group_into_sessions
from changeling.evaluation.real_captures import CaptureLabel, LoadedCapture, evaluate_captures, session_in_scope
from changeling.storage.results_db import ResultsDB

ROOT = Path(__file__).resolve().parent.parent
FOXIO = ROOT / "tests/data/foxio_ja4/pcap/chrome-cloudflare-quic-with-secrets.pcapng"


def _scenario_bundles(*ids):
    by_id = {s.scenario_id: s for s in build_scenarios()}
    out = []
    for i, sid in enumerate(ids):
        from dataclasses import replace
        out += [replace(b, src_ip=f"10.1.{i}.1") for b in by_id[sid].bundles]
    return out


def _label(tmp_path, name, category="spoofed", data=b"pcap-bytes", **kw):
    pcap = tmp_path / f"{name}.pcap"
    pcap.write_bytes(data + name.encode())
    return CaptureLabel(name=name, pcap=pcap, category=category, targets=kw.pop("targets", ["*"]), **kw)


def _loader(bundles, owned=None, calls=None):
    def load(label):
        if calls is not None:
            calls.append(label.name)
        return LoadedCapture(list(bundles), set(owned or ()))
    return load


def test_pcap_sha256_streams(tmp_path):
    path = tmp_path / "x.pcap"
    path.write_bytes(b"a" * (3 << 20))
    assert pcap_sha256(path) == hashlib.sha256(b"a" * (3 << 20)).hexdigest()


def test_import_stores_run_with_label(tmp_path):
    bundles = _scenario_bundles("spoof_sni_host_mismatch", "benign_honest_curl")
    label = _label(tmp_path, "spoof-sni-20261106-101010", targets=["other.example"])   # only the spoof has this Host
    with ResultsDB(tmp_path / "r.db") as db:
        [outcome] = import_labeled_captures([label], db, scoring=ScoringConfig(), loader=_loader(bundles))
        assert outcome.status == "imported" and outcome.run_id
        run = db.run(outcome.run_id)
        assert run["source"] == label.name and run["keylog_used"] == 0   # no key log, nothing decrypted
        row = db.label(outcome.run_id)
        expected = [s.session_id for s in group_into_sessions(bundles) if session_in_scope(s.flows, label, set())]
        assert row["origin"] == "labels.yaml" and row["label"] == "spoofed"
        assert row["capture_name"] == label.name and row["category"] == "spoof-sni"
        assert row["pcap_sha256"] == pcap_sha256(label.pcap)
        assert row["in_scope_sessions"] == expected and 0 < len(expected) < outcome.sessions
        assert outcome.in_scope_sessions == len(expected)


def test_reimport_refreshes_label_without_storing_again(tmp_path):
    bundles = _scenario_bundles("benign_honest_curl")
    label = _label(tmp_path, "cap", category="benign")
    calls = []
    with ResultsDB(tmp_path / "r.db") as db:
        first = import_labeled_captures([label], db, scoring=ScoringConfig(), loader=_loader(bundles, calls=calls))[0]
        label.category = "anomalous"
        label.note = "relabelled"
        second = import_labeled_captures([label], db, scoring=ScoringConfig(), loader=_loader(bundles, calls=calls))[0]
        assert calls == ["cap", "cap"]                  # re-loaded for the scope, never stored twice
        assert second.status == "refreshed" and second.run_id == first.run_id
        assert len(db.runs()) == 1
        row = db.label(first.run_id)
        assert row["label"] == "anomalous" and row["note"] == "relabelled" and row["origin"] == "labels.yaml"


def test_import_missing_pcap_is_error_not_crash(tmp_path):
    label = _label(tmp_path, "gone")
    label.pcap.unlink()
    keyless = _label(tmp_path, "nokeys", keylog=tmp_path / "missing.keys.log", scope="keylog")
    with ResultsDB(tmp_path / "r.db") as db:
        outcomes = import_labeled_captures([label, keyless], db, scoring=ScoringConfig(), loader=_loader([]))
        assert [o.status for o in outcomes] == ["error", "error"]
        assert "not found" in outcomes[0].error and "key log" in outcomes[1].error
        assert db.runs() == []


def test_import_verdicts_equal_evaluate_captures(tmp_path):
    bundles = _scenario_bundles("spoof_sni_host_mismatch", "benign_honest_curl", "spoof_ua_and_ja4h2_drift")
    label = _label(tmp_path, "mixed", targets=["*"])
    loader = _loader(bundles)
    _, [evaluated] = evaluate_captures([label], loader=loader)
    with ResultsDB(tmp_path / "r.db") as db:
        [outcome] = import_labeled_captures([label], db, scoring=ScoringConfig(), loader=loader)
        scope = set(db.label(outcome.run_id)["in_scope_sessions"])
        stored = sorted((s["session_id"], s["verdict"]) for s in db.run_sessions(outcome.run_id) if s["session_id"] in scope)
        assert stored == sorted(evaluated.verdicts)


def test_progress_names_each_capture(tmp_path):
    stages = []
    labels = [_label(tmp_path, "a"), _label(tmp_path, "b")]
    with ResultsDB(tmp_path / "r.db") as db:
        import_labeled_captures(labels, db, scoring=ScoringConfig(), loader=_loader(_scenario_bundles("benign_honest_curl")),
                                progress=stages.append)
    assert stages[0] == "import a" and "import b" in stages and "decide" in stages


# ---- CLI ----

def _labels_file(tmp_path, entries):
    import yaml
    path = tmp_path / "labels.yaml"
    path.write_text(yaml.safe_dump({"captures": entries}))
    return path


def test_cli_import_labeled_exit_codes(tmp_path, capsys):
    from changeling.cli import main

    db = tmp_path / "r.db"
    assert main(["import-labeled", str(tmp_path / "none.yaml"), "--db", str(db)]) == 2
    bad = _labels_file(tmp_path, [{"name": "x"}])
    assert main(["import-labeled", str(bad), "--db", str(db)]) == 2
    shutil.copy(FOXIO, tmp_path / "fox.pcapng")
    good = _labels_file(tmp_path, [{"name": "fox", "pcap": "fox.pcapng", "category": "benign", "targets": ["*"]}])
    assert main(["import-labeled", str(good), "--db", str(db), "--audit", str(tmp_path / "a.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "fox: imported" in out
    assert main(["import-labeled", str(good), "--db", str(db)]) == 0
    assert "fox: refreshed" in capsys.readouterr().out
    missing = _labels_file(tmp_path, [{"name": "gone", "pcap": "gone.pcap", "category": "benign", "targets": ["*"]}])
    assert main(["import-labeled", str(missing), "--db", str(db)]) == 1
    with ResultsDB(db, read_only=True) as r:
        assert len(r.runs()) == 1 and list(r.labels().values())[0]["label"] == "benign"


def test_reimport_recomputes_scope_when_targets_change(tmp_path):
    """Review finding: a refresh kept the old in_scope_sessions, so narrowing
    `targets` in labels.yaml never reached the stored tally."""
    bundles = _scenario_bundles("spoof_sni_host_mismatch", "benign_honest_curl")
    label = _label(tmp_path, "cap", targets=["*"])
    with ResultsDB(tmp_path / "r.db") as db:
        first = import_labeled_captures([label], db, scoring=ScoringConfig(), loader=_loader(bundles))[0]
        assert len(db.label(first.run_id)["in_scope_sessions"]) == 2
        label.targets = ["other.example"]
        second = import_labeled_captures([label], db, scoring=ScoringConfig(), loader=_loader(bundles))[0]
        assert second.status == "refreshed" and len(db.runs()) == 1
        assert len(db.label(first.run_id)["in_scope_sessions"]) == 1 and second.in_scope_sessions == 1


def test_corrupt_capture_is_an_error_outcome(tmp_path):
    def broken(label):
        if label.name == "bad":
            raise ValueError("not a pcap")
        return LoadedCapture(_scenario_bundles("benign_honest_curl"), set())
    labels = [_label(tmp_path, "bad"), _label(tmp_path, "good", category="benign")]
    with ResultsDB(tmp_path / "r.db") as db:
        outcomes = import_labeled_captures(labels, db, scoring=ScoringConfig(), loader=broken)
        assert [o.status for o in outcomes] == ["error", "imported"]
        assert "not a pcap" in outcomes[0].error and len(db.runs()) == 1


def test_expected_verdict_is_stored_with_the_label(tmp_path):
    bundles = _scenario_bundles("benign_honest_curl")
    label = _label(tmp_path, "cap", category="benign", expect="CONSISTENT")
    with ResultsDB(tmp_path / "r.db") as db:
        [outcome] = import_labeled_captures([label], db, scoring=ScoringConfig(), loader=_loader(bundles))
        assert db.label(outcome.run_id)["expect"] == "CONSISTENT"


def test_a_run_stored_without_its_label_is_adopted_not_duplicated(tmp_path, monkeypatch):
    """The label write failing after the run was stored left an unlabeled
    run; the next import stored the capture again."""
    from changeling.dataset import import_labeled as module

    bundles = _scenario_bundles("benign_honest_curl")
    label = _label(tmp_path, "cap", category="benign")
    with ResultsDB(tmp_path / "r.db") as db:
        real = module._store_label
        monkeypatch.setattr(module, "_store_label", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
        with pytest.raises(RuntimeError):
            import_labeled_captures([label], db, scoring=ScoringConfig(), loader=_loader(bundles))
        assert len(db.runs()) == 1 and db.labels() == {}
        monkeypatch.setattr(module, "_store_label", real)
        [outcome] = import_labeled_captures([label], db, scoring=ScoringConfig(), loader=_loader(bundles))
        assert outcome.status == "refreshed" and len(db.runs()) == 1
        assert db.label(outcome.run_id)["label"] == "benign"


def test_an_unrelated_unlabeled_run_is_never_adopted(tmp_path):
    from changeling.pipeline import run_pipeline

    label = _label(tmp_path, "cap", category="benign")
    with ResultsDB(tmp_path / "r.db") as db:
        run_pipeline(_scenario_bundles("spoof_sni_host_mismatch"), results_db=db, source="cap")       # same name, other flows
        run_pipeline(_scenario_bundles("benign_honest_curl"), results_db=db, source="something.pcap")  # same flows, other name
        [outcome] = import_labeled_captures([label], db, scoring=ScoringConfig(),
                                            loader=_loader(_scenario_bundles("benign_honest_curl")))
        assert outcome.status == "imported" and len(db.runs()) == 3


def test_cli_reports_a_broken_config_without_a_traceback(tmp_path, capsys):
    from changeling.cli import main

    shutil.copy(FOXIO, tmp_path / "fox.pcapng")
    good = _labels_file(tmp_path, [{"name": "fox", "pcap": "fox.pcapng", "category": "benign", "targets": ["*"]}])
    config = tmp_path / "broken.yaml"
    config.write_text("thresholds: [unclosed\n")
    assert main(["import-labeled", str(good), "--db", str(tmp_path / "r.db"), "--config", str(config)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error:") and "broken.yaml" in err and "Traceback" not in err
