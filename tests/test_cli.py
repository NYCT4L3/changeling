"""CLI tests. The capture front-end is faked so these run anywhere."""

import ast
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

from changeling.cli import main
from changeling.dataset.scenarios import build_scenarios

ROOT = Path(__file__).resolve().parent.parent


def test_demo_prints_verdicts_and_metrics(capsys, tmp_path):
    code = main(["demo", "--audit", str(tmp_path / "a.jsonl"), "--report", str(tmp_path / "r.md")])
    out = capsys.readouterr().out
    assert code == 0
    assert "Sessions analysed: 22" in out and "TP=12" in out and "FLAGGED" in out
    assert "[spoof_sni_host_mismatch]" in out and "[benign_chrome_http1]" in out
    assert out.count("CONSISTENT (") == 8 and out.count("UNCERTAIN (") == 1
    assert (tmp_path / "a.jsonl").exists() and (tmp_path / "r.md").exists()


def test_verify_log_ok_then_tampered(capsys, tmp_path):
    log = tmp_path / "a.jsonl"
    main(["demo", "--audit", str(log)])
    capsys.readouterr()
    assert main(["verify-log", str(log)]) == 0
    assert "intact" in capsys.readouterr().out

    lines = log.read_text(encoding="utf-8").splitlines()
    target = next(i for i, line in enumerate(lines) if '"verdict": "FLAGGED"' in line)
    lines[target] = lines[target].replace('"verdict": "FLAGGED"', '"verdict": "CONSISTENT"')  # downgrade a verdict
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert main(["verify-log", str(log)]) == 1
    assert "TAMPERED" in capsys.readouterr().out


def _touch(directory):
    path = directory / "x.pcap"
    path.write_bytes(b"")
    return path


def _fake_capture(monkeypatch, bundles):
    pkg = types.ModuleType("changeling.capture")
    pkg.__path__ = []
    tc = types.ModuleType("changeling.capture.traffic_capture")
    tc.load_pcap = lambda path: ["pkt"] * 5
    fm = types.ModuleType("changeling.capture.flow_manager")
    fm.create_flows = lambda packets: {f"id{i}": f"flow{i}" for i in range(len(bundles))}
    for name, mod in (("changeling.capture", pkg), ("changeling.capture.traffic_capture", tc), ("changeling.capture.flow_manager", fm)):
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.setattr("changeling.fingerprinting.bundle.build_flow_fingerprint", mock.Mock(side_effect=list(bundles)))


def test_analyze_missing_file_is_a_clean_error(capsys):
    assert main(["analyze", "does/not/exist.pcap"]) == 2
    assert "capture file not found" in capsys.readouterr().err


def test_analyze_runs_pcap_through_pipeline(monkeypatch, capsys, tmp_path):
    bundles = list(next(s for s in build_scenarios() if s.scenario_id == "spoof_sni_host_mismatch").bundles)
    _fake_capture(monkeypatch, bundles)
    assert main(["analyze", str(_touch(tmp_path)), "--report", str(tmp_path / "r.md")]) == 0
    out = capsys.readouterr().out
    assert "Loaded 5 packets, 1 flows." in out and "FLAGGED" in out
    assert "sni_matches_host_header" in (tmp_path / "r.md").read_text(encoding="utf-8")


def test_analyze_reports_unattributed_flows(monkeypatch, capsys, tmp_path):
    from dataclasses import replace
    good = build_scenarios()[0].bundles[0]
    midstream = replace(good, flow_id="mid1", ja4t=None, ja4=None)
    _fake_capture(monkeypatch, [good, midstream])
    assert main(["analyze", str(_touch(tmp_path))]) == 0
    out = capsys.readouterr().out
    assert "1 of 2 flows were not judged" in out and "mid-connection" in out


def test_analyze_with_reference_adds_labels_without_changing_verdict(monkeypatch, capsys, tmp_path):
    bundles = list(next(s for s in build_scenarios() if s.scenario_id == "benign_chrome_http1").bundles)[:1]
    _fake_capture(monkeypatch, bundles)
    assert main(["analyze", str(_touch(tmp_path)), "--reference", str(ROOT / "changeling" / "reference" / "reference_table.json")]) == 0
    out = capsys.readouterr().out
    assert "CONSISTENT" in out and "Windows 11 TCP stack" in out


def test_cli_core_imports_stay_off_the_reference_package_at_module_level():
    from tests.import_scan import imported_modules

    mods = imported_modules(ROOT / "changeling" / "cli.py", top_level_only=True)
    assert not any(m == "changeling.reference" or m.startswith("changeling.reference.")
                   or "reference_enrichment" in m.split(".") for m in mods)

def test_verify_log_missing_file_is_an_error_not_a_pass(capsys, tmp_path):
    assert main(["verify-log", str(tmp_path / "nope.jsonl")]) == 2
    assert "not found" in capsys.readouterr().err


# ---- GUI M1: export-csv ------------------------------------------------------

def test_cli_export_csv_flows_latest(tmp_path, capsys):
    db = tmp_path / "r.db"
    assert main(["demo", "--db", str(db)]) == 0
    capsys.readouterr()
    out = tmp_path / "flows.csv"
    assert main(["export-csv", "flows", "--db", str(db), "--run", "latest", "-o", str(out)]) == 0
    assert out.read_text().startswith("timestamp,flow_id,")


def test_cli_export_csv_missing_db_exits_2(tmp_path, capsys):
    assert main(["export-csv", "flows", "--db", str(tmp_path / "none.db")]) == 2
    assert "error" in capsys.readouterr().err


def test_cli_export_csv_audit(tmp_path, capsys):
    log = tmp_path / "a.jsonl"
    main(["demo", "--audit", str(log)])
    capsys.readouterr()
    assert main(["export-csv", "audit", str(log)]) == 0
    assert capsys.readouterr().out.startswith("logged_at,kind,id,")
    assert main(["export-csv", "audit", str(tmp_path / "missing.jsonl")]) == 2


def test_cli_export_csv_reads_v1_db_without_migrating(tmp_path, capsys):
    from tests.test_results_db import make_v1_db
    db = tmp_path / "v1.db"
    make_v1_db(db)
    before = db.read_bytes()
    assert main(["export-csv", "flows", "--db", str(db), "--run", "oldrun", "-o", str(tmp_path / "o.csv")]) == 0
    assert db.read_bytes() == before


def test_cli_export_csv_newer_schema_exits_2(tmp_path, capsys):
    import sqlite3
    db = tmp_path / "new.db"
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    assert main(["export-csv", "flows", "--db", str(db)]) == 2
    assert "schema version" in capsys.readouterr().err


def test_cli_export_csv_audit_malformed_exits_2(tmp_path, capsys):
    log = tmp_path / "a.jsonl"
    log.write_text("{}\nnot json\n", encoding="utf-8")
    assert main(["export-csv", "audit", str(log)]) == 2
    assert "line 2" in capsys.readouterr().err


# --- live capture (M5): check-capture / live-capture with the fake dumpcap ---------------------

import os as _os
import re as _re

FAKE_DUMPCAP = [sys.executable, str(Path(__file__).resolve().parent / "fake_dumpcap.py")]


@pytest.fixture
def fake_dumpcap(monkeypatch, tmp_path):
    from scapy.all import rdpcap, wrpcap

    import changeling.capture.live as live

    packets = rdpcap(str(Path(__file__).resolve().parent / "data" / "foxio_ja4" / "pcap" / "tls-handshake.pcapng"))
    half = len(packets) // 2
    srcs = []
    for n, chunk in enumerate((packets[:half], packets[half:])):
        path = tmp_path / f"src{n}.pcap"
        wrpcap(str(path), chunk)
        srcs.append(str(path))
    monkeypatch.setenv("FAKE_DUMPCAP_SOURCES", _os.pathsep.join(srcs * 2))
    monkeypatch.setenv("FAKE_DUMPCAP_TICK", "0.2")
    monkeypatch.delenv("FAKE_DUMPCAP_MODE", raising=False)
    monkeypatch.setattr(live, "dumpcap_command", lambda: list(FAKE_DUMPCAP))
    real = live.run_live_session

    def stop_after_one_preview(capture, **kwargs):
        seen = []
        on_preview, should_stop = kwargs["on_preview"], kwargs["should_stop"]
        kwargs["on_preview"] = lambda *a: (seen.append(1), on_preview(*a))
        kwargs["should_stop"] = lambda: bool(seen) or should_stop()
        kwargs["poll_s"] = 0.05
        return real(capture, **kwargs)

    monkeypatch.setattr(live, "run_live_session", stop_after_one_preview)
    return monkeypatch


def test_check_capture_ready(fake_dumpcap, capsys):
    assert main(["check-capture", "--iface", "wlo1"]) == 0
    assert "ready" in capsys.readouterr().out.lower()


def test_check_capture_denied_prints_a_fix(fake_dumpcap, capsys):
    fake_dumpcap.setenv("FAKE_DUMPCAP_MODE", "denied")
    assert main(["check-capture", "--iface", "wlo1"]) == 1
    assert "wireshark" in capsys.readouterr().out.lower()


def test_check_capture_without_dumpcap(monkeypatch, capsys):
    import changeling.capture.live as live

    monkeypatch.setattr(live, "dumpcap_command", lambda: None)
    monkeypatch.setattr(live, "DUMPCAP_INSTALL_PATHS", ())
    assert main(["check-capture"]) == 2


def _live_args(tmp_path, *extra):
    return ["live-capture", "--iface", "wlo1", "--window", "10", "--horizon", "1", "--max-minutes", "1",
            "--out-dir", str(tmp_path / "live"), *extra]


def test_live_capture_prints_passes_and_the_final_analysis(fake_dumpcap, capsys, tmp_path):
    assert main(_live_args(tmp_path, "--no-db")) == 0
    out = capsys.readouterr().out
    assert _re.search(r"\[\d+s\] \d+ packets, \d+ flows", out)
    assert "Sessions analysed:" in out
    assert (tmp_path / "live" / "capture.pcap").is_file()


def test_live_capture_stores_exactly_one_run(fake_dumpcap, capsys, tmp_path):
    db = tmp_path / "x.db"
    assert main(_live_args(tmp_path, "--db", str(db))) == 0
    capsys.readouterr()
    assert main(["db-summary", "--db", str(db)]) == 0
    assert f"{db}: 1 runs" in capsys.readouterr().out


def test_live_capture_rejects_a_short_window(fake_dumpcap, capsys, tmp_path):
    assert main(["live-capture", "--iface", "wlo1", "--window", "5", "--out-dir", str(tmp_path)]) == 2


def test_live_capture_start_failure_exits_1(fake_dumpcap, capsys, tmp_path):
    fake_dumpcap.setenv("FAKE_DUMPCAP_MODE", "badfilter")
    assert main(_live_args(tmp_path, "--no-db", "--filter", "tcp port nope")) == 1
    assert "Invalid capture filter" in capsys.readouterr().err


def test_cli_reports_unwritable_home_without_traceback(tmp_path, monkeypatch, capsys):
    """Review focus: a data folder that cannot be created is one clear line
    naming the folder and CHANGELING_HOME, exit 2 -- never a traceback."""
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("CHANGELING_HOME", str(blocker / "below"))
    monkeypatch.setattr("changeling.cli.DEFAULT_DB", None)
    pcap = ROOT / "tests" / "data" / "foxio_ja4" / "pcap" / "tls-sni.pcapng"
    assert main(["analyze", str(pcap)]) == 2
    err = capsys.readouterr().err
    assert str(blocker / "below") in err and "CHANGELING_HOME" in err
    assert "Traceback" not in err


def test_default_database_follows_changeling_home(tmp_path, monkeypatch, capsys):
    home = tmp_path / "hö me"
    monkeypatch.setenv("CHANGELING_HOME", str(home))
    monkeypatch.setattr("changeling.cli.DEFAULT_DB", None)
    pcap = ROOT / "tests" / "data" / "foxio_ja4" / "pcap" / "tls-sni.pcapng"
    assert main(["analyze", str(pcap)]) == 0
    assert (home / "data" / "results.db").is_file()
    assert (home / "config.yaml").is_file()


def _blocked_home(tmp_path, monkeypatch):
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("CHANGELING_HOME", str(blocker / "below"))
    monkeypatch.setattr("changeling.cli.DEFAULT_DB", None)
    return blocker / "below"


def _assert_one_line_error(capsys, *needles):
    err = capsys.readouterr().err
    assert "Traceback" not in err
    for needle in needles:
        assert needle in err, needle


def test_import_labeled_reports_unwritable_home_without_traceback(tmp_path, monkeypatch, capsys):
    home = _blocked_home(tmp_path, monkeypatch)
    pcap = ROOT / "tests" / "data" / "foxio_ja4" / "pcap" / "tls-sni.pcapng"
    labels = tmp_path / "labels.yaml"
    labels.write_text(f"captures:\n  - name: one\n    pcap: {pcap}\n    category: benign\n    targets: ['*']\n",
                      encoding="utf-8")
    assert main(["import-labeled", str(labels)]) == 2
    _assert_one_line_error(capsys, str(home), "CHANGELING_HOME")


def test_live_capture_reports_unwritable_home_without_traceback(tmp_path, monkeypatch, capsys):
    home = _blocked_home(tmp_path, monkeypatch)
    monkeypatch.setattr("changeling.capture.live.dumpcap_command", lambda: ["dumpcap-not-run"])
    assert main(["live-capture", "--iface", "lo"]) == 2
    _assert_one_line_error(capsys, str(home), "CHANGELING_HOME")


@pytest.mark.skipif(not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() == 0,
                    reason="needs POSIX permissions and a non-root user")
def test_analyze_reports_a_read_only_data_folder_without_traceback(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    (home / "data").mkdir(parents=True)
    monkeypatch.setenv("CHANGELING_HOME", str(home))
    monkeypatch.setattr("changeling.cli.DEFAULT_DB", None)
    (home / "data").chmod(0o500)
    try:
        pcap = ROOT / "tests" / "data" / "foxio_ja4" / "pcap" / "tls-sni.pcapng"
        assert main(["analyze", str(pcap)]) == 2
    finally:
        (home / "data").chmod(0o700)
    _assert_one_line_error(capsys, str(home / "data" / "results.db"))


def test_an_explicit_db_folder_error_names_the_folder_only(tmp_path, capsys):
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    pcap = ROOT / "tests" / "data" / "foxio_ja4" / "pcap" / "tls-sni.pcapng"
    assert main(["analyze", str(pcap), "--db", str(blocker / "below" / "r.db")]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and str(blocker / "below") in err and "CHANGELING_HOME" not in err


def test_live_capture_refuses_a_folder_that_already_holds_a_capture(fake_dumpcap, capsys, tmp_path):
    """Every ring file in the folder is merged at the end, so an old
    capture's files would silently become part of the new run."""
    assert main(_live_args(tmp_path)) == 0
    capsys.readouterr()
    assert main(_live_args(tmp_path)) == 2
    assert "already holds a capture" in capsys.readouterr().err
