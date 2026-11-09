"""Real pcap + real key log through the CLI, the GUI service and the results DB."""

import pytest
from pathlib import Path
import sqlite3

from scapy.utils import wrpcap

from crosslayer.cli import main
from crosslayer.gui.service import Dashboard
from tests.tls_sessions import make_tls_session

SPOOF_REQUEST = b"GET / HTTP/1.1\r\nHost: evil.example\r\nUser-Agent: Mozilla/5.0 Chrome/131.0\r\n\r\n"


def _capture(tmp_path, request=None):
    session = make_tls_session(tmp_path / "tls", version="1.3", **({"request": request} if request else {}))
    pcap = tmp_path / "capture.pcap"
    wrpcap(str(pcap), session.packets)
    return pcap, session.keylog_path


def test_cli_analyze_with_keylog_flags_the_spoofed_host_and_stores_the_run(tmp_path, capsys):
    pcap, keylog = _capture(tmp_path, SPOOF_REQUEST)
    db = tmp_path / "results.db"

    assert main(["analyze", str(pcap), "--db", str(db)]) == 0
    without = capsys.readouterr().out
    assert main(["analyze", str(pcap), "--keylog", str(keylog), "--db", str(db),
                 "--report", str(tmp_path / "r.md")]) == 0
    with_keys = capsys.readouterr().out

    assert "FLAGGED" not in without            # encrypted: Host header invisible
    assert "Decrypted 1 of 1 TLS/QUIC flows" in with_keys
    assert "FLAGGED" in with_keys and "sni_matches_host_header" in with_keys
    assert (tmp_path / "r_graphs" / "verdicts.png").exists()
    assert "![Session verdicts](r_graphs/verdicts.png)" in (tmp_path / "r.md").read_text(encoding="utf-8")

    conn = sqlite3.connect(db)
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 2
    decrypted, host = conn.execute("SELECT decrypted, http_host FROM flows ORDER BY rowid DESC LIMIT 1").fetchone()
    assert decrypted == 1 and host == "evil.example"

    assert main(["db-summary", "--db", str(db)]) == 0
    assert "2 runs" in capsys.readouterr().out


def test_cli_rejects_a_missing_keylog(tmp_path, capsys):
    pcap, _ = _capture(tmp_path)
    assert main(["analyze", str(pcap), "--keylog", str(tmp_path / "nope.log"), "--no-db"]) == 2
    assert "key log not found" in capsys.readouterr().err


def test_gui_keylog_is_used_once_then_deleted(tmp_path):
    pcap, keylog = _capture(tmp_path, SPOOF_REQUEST)
    dashboard = Dashboard(tmp_path / "gui", results_db_path=tmp_path / "gui.db")
    token = dashboard.store_keylog(keylog.read_bytes())["token"]
    assert dashboard.keylog_file(token).stat().st_mode & 0o077 == 0     # owner-only

    run = dashboard.run_analyze(pcap, keylog_token=token)
    assert run["counts"] == {"FLAGGED": 1} and "Decrypted 1 of 1" in run["note"]
    assert not dashboard.keylog_file(token).exists()                     # secrets don't linger
    assert run["run_id"]

    with pytest.raises(ValueError, match="expired or was already used"):   # nothing left to use
        dashboard.run_analyze(pcap, keylog_token=token)
    assert dashboard.run_analyze(pcap)["counts"] != {"FLAGGED": 1}       # without keys the spoof is hidden


def test_gui_rejects_a_file_that_is_not_a_keylog(tmp_path):
    dashboard = Dashboard(tmp_path, results_db_path=tmp_path / "gui.db")
    assert "error" in dashboard.store_keylog(b"this is not a key log\n")
    assert list(Path(tmp_path).glob(".pending_keylog*")) == []
