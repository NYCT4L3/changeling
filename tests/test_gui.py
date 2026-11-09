"""GUI tests: service layer, real HTTP server on a free port, security guards."""

import json
import sys
import threading
import types
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import pytest

from crosslayer.dataset.scenarios import build_scenarios
from crosslayer.gui.server import create_server
from crosslayer.gui.service import Dashboard
from tests.test_gui_server import _get, _post, server, wait_job  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parent.parent


def _fake_capture(monkeypatch, bundles):
    pkg = types.ModuleType("crosslayer.capture"); pkg.__path__ = []
    tc = types.ModuleType("crosslayer.capture.traffic_capture"); tc.load_pcap = lambda path: ["pkt"] * 5
    fm = types.ModuleType("crosslayer.capture.flow_manager")
    fm.create_flows = lambda packets: {f"id{i}": f"flow{i}" for i in range(len(bundles))}
    for name, mod in (("crosslayer.capture", pkg), ("crosslayer.capture.traffic_capture", tc), ("crosslayer.capture.flow_manager", fm)):
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.setattr("crosslayer.fingerprinting.bundle.build_flow_fingerprint", mock.Mock(side_effect=list(bundles)))


# ---------- service ----------

def test_demo_returns_sessions_counts_and_both_policies(tmp_path):
    run = Dashboard(tmp_path).run_demo()
    assert len(run["sessions"]) == 20
    assert run["counts"] == {"CONSISTENT": 7, "FLAGGED": 6, "SUSPICIOUS": 6, "UNCERTAIN": 1}
    assert run["evaluation"]["lenient"]["tp"] == 11 and run["evaluation"]["strict"]["fn"] == 5
    flagged = next(s for s in run["sessions"] if s["label"] == "spoof_sni_host_mismatch")
    assert flagged["verdict"] == "FLAGGED" and flagged["reasons"][0]["source"] == "sni_matches_host_header"
    assert "Evaluation" in run["report_markdown"]


def test_verify_then_tamper_demo_leaves_real_log_intact(tmp_path):
    dash = Dashboard(tmp_path)
    assert "error" in dash.tamper_demo()          # nothing logged yet
    dash.run_demo()
    assert dash.verify() == {"ok": True, "bad_line": None, "records": 20, "log": "audit.jsonl"}
    result = dash.tamper_demo()
    assert result["ok"] is False and result["bad_line"] == result["edited_line"]
    assert result["original_log_still_ok"] is True and dash.verify()["ok"] is True


def test_analyze_notes_unattributed_flows(monkeypatch, tmp_path):
    from dataclasses import replace
    good = build_scenarios()[0].bundles[0]
    _fake_capture(monkeypatch, [good, replace(good, flow_id="mid", ja4t=None, ja4=None)])
    run = Dashboard(tmp_path).run_analyze(tmp_path / "x.pcap")
    assert "1 of 2 flows were not judged" in run["note"] and "mid-connection" in run["note"] and len(run["sessions"]) == 1


def test_analyze_with_reference_labels(monkeypatch, tmp_path):
    _fake_capture(monkeypatch, list(build_scenarios()[0].bundles)[:1])
    run = Dashboard(tmp_path).run_analyze(tmp_path / "x.pcap", use_reference=True)
    assert "Windows 11 TCP stack" in run["sessions"][0]["reference_labels"]
    assert run["sessions"][0]["verdict"] == "CONSISTENT"


def test_demo_reports_pipeline_stages_and_keeps_live_view(tmp_path):
    stages = []
    dash = Dashboard(tmp_path)
    run = dash.run_demo(progress=stages.append)
    assert stages == ["decide", "audit", "explain", "report"]          # no "remember": demo is never stored
    assert run["run_id"] == "current" and run["stored"] is False
    assert dash.current_view is not None and len(dash.current_view.sessions) == 20
    assert dash.current_stored_id is None


def test_analyze_stores_by_default_and_view_matches_db(monkeypatch, tmp_path):
    from crosslayer.reporting.run_view import build_stored_run_view
    from crosslayer.storage.results_db import ResultsDB

    _fake_capture(monkeypatch, list(build_scenarios()[0].bundles))
    dash = Dashboard(tmp_path, results_db_path=tmp_path / "r.db")
    stages = []
    run = dash.run_analyze(tmp_path / "x.pcap", progress=stages.append)
    assert stages[0] == "load" and "remember" in stages and run["stored"] is True
    assert run["run_id"] == dash.current_stored_id and len(run["run_id"]) == 32
    with ResultsDB(tmp_path / "r.db") as db:
        assert dash.current_view.to_dict() == build_stored_run_view(db, run["run_id"]).to_dict()


def test_analyze_store_false_leaves_no_db(monkeypatch, tmp_path):
    _fake_capture(monkeypatch, list(build_scenarios()[0].bundles))
    dash = Dashboard(tmp_path, results_db_path=tmp_path / "r.db")
    run = dash.run_analyze(tmp_path / "x.pcap", store=False)
    assert run["run_id"] == "current" and run["stored"] is False and not (tmp_path / "r.db").exists()


def test_analyze_embedded_false_skips_embedded_keys(monkeypatch, tmp_path):
    _fake_capture(monkeypatch, list(build_scenarios()[0].bundles))
    spy = mock.Mock(return_value=None)
    monkeypatch.setattr("crosslayer.fingerprinting.tls_decrypt.embedded_keylog", spy)
    Dashboard(tmp_path).run_analyze(tmp_path / "x.pcap", embedded=False, store=False)
    spy.assert_not_called()


def test_llm_model_is_passed_to_the_explainer(monkeypatch, tmp_path):
    seen = {}

    class FakeExplainer:
        def __init__(self, model=None, redact_ips=False, **kw):
            seen.update(model=model, redact=redact_ips)

        def explain(self, results, bundles):
            raise RuntimeError("stop here")

    monkeypatch.setattr("crosslayer.explanation.llm_explainer.LLMExplainer", FakeExplainer)
    with pytest.raises(RuntimeError):
        Dashboard(tmp_path).run_demo(use_llm=True, redact=True, model="qwen2.5:7b")
    assert seen == {"model": "qwen2.5:7b", "redact": True}


def test_unreadable_db_fails_fast_before_loading_and_keeps_keylog(monkeypatch, tmp_path):
    _fake_capture(monkeypatch, list(build_scenarios()[0].bundles))
    monkeypatch.setattr(sys.modules["crosslayer.capture.traffic_capture"], "load_pcap",
                        mock.Mock(side_effect=AssertionError("should not load")))
    (tmp_path / "r.db").write_bytes(b"junk, not sqlite" * 20)
    dash = Dashboard(tmp_path, results_db_path=tmp_path / "r.db")
    line = b"CLIENT_RANDOM " + b"aa" * 32 + b" " + b"bb" * 48 + b"\n"
    token = dash.store_keylog(line)["token"]
    with pytest.raises(RuntimeError, match="untick .Store in results DB."):
        dash.run_analyze(tmp_path / "x.pcap", keylog_token=token)
    assert dash.keylog_file(token).exists()              # not consumed by a run that never happened


def test_keylog_token_used_once_and_discarded_at_startup(monkeypatch, tmp_path):
    _fake_capture(monkeypatch, list(build_scenarios()[0].bundles))
    dash = Dashboard(tmp_path)
    line = b"CLIENT_RANDOM " + b"aa" * 32 + b" " + b"bb" * 48 + b"\n"
    token = dash.store_keylog(line)["token"]
    assert len(token) == 16 and (dash.keylog_file(token).stat().st_mode & 0o777) == 0o600
    dash.run_analyze(tmp_path / "x.pcap", keylog_token=token, store=False)
    assert not dash.keylog_file(token).exists()
    token = dash.store_keylog(line)["token"]
    Dashboard(tmp_path)                                    # a restart never keeps someone's secrets
    assert not dash.keylog_file(token).exists()


def test_keylog_token_isolated_between_uploads(monkeypatch, tmp_path):
    _fake_capture(monkeypatch, list(build_scenarios()[0].bundles))
    dash = Dashboard(tmp_path)
    line = b"CLIENT_RANDOM " + b"aa" * 32 + b" " + b"bb" * 48 + b"\n"
    a, b = dash.store_keylog(line)["token"], dash.store_keylog(line)["token"]
    assert a != b
    dash.run_analyze(tmp_path / "x.pcap", keylog_token=None, store=False)    # tab B: no key log
    assert dash.keylog_file(a).exists() and dash.keylog_file(b).exists()
    _fake_capture(monkeypatch, list(build_scenarios()[0].bundles))
    dash.run_analyze(tmp_path / "x.pcap", keylog_token=a, store=False)
    assert not dash.keylog_file(a).exists() and dash.keylog_file(b).exists()


def test_stale_pending_keylogs_expire(monkeypatch, tmp_path):
    import os
    dash = Dashboard(tmp_path)
    line = b"CLIENT_RANDOM " + b"aa" * 32 + b" " + b"bb" * 48 + b"\n"
    old = dash.store_keylog(line)["token"]
    stale = dash.keylog_file(old).stat().st_mtime - 3600
    os.utime(dash.keylog_file(old), (stale, stale))
    dash.store_keylog(line)
    assert not dash.keylog_file(old).exists()


def test_last_report_belongs_to_current_run(tmp_path):
    dash = Dashboard(tmp_path)
    assert dash.last_report == ""
    dash.run_demo()
    assert dash.last_report and dash.list_runs()["current"]["run_id"] == "current"


# ---------- server ----------

def test_serves_the_page_and_report(server):
    page = urllib.request.urlopen(server + "/").read().decode()
    assert "Fingerprint Impersonation Detector" in page
    assert _get(server, "/api/report")[0] == 404           # no run yet
    wait_job(server, _post(server, "/api/demo")[1]["job_id"])
    status, body, _ = _get(server, "/api/report")
    assert status == 200 and b"Evaluation" in body


def test_demo_over_http_then_verify(server):
    status, body = _post(server, "/api/demo")
    assert status == 202
    run = wait_job(server, body["job_id"])["result"]
    assert len(run["sessions"]) == 20
    status, check = _post(server, "/api/verify")
    assert status == 200 and check["ok"] is True
    status, tamper = _post(server, "/api/tamper-demo")
    assert status == 200 and tamper["ok"] is False


def test_post_without_header_is_rejected(server):
    req = urllib.request.Request(server + "/api/demo", data=b"", method="POST")
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(req)
    assert err.value.code == 403


def test_foreign_host_header_is_rejected(server):
    status, body = _post(server, "/api/demo", host="evil.example")
    assert status == 403 and "bad host" in body["error"]


def test_upload_goes_through_pipeline(server, monkeypatch):
    _fake_capture(monkeypatch, list(next(s for s in build_scenarios() if s.scenario_id == "spoof_sni_host_mismatch").bundles))
    status, body = _post(server, "/api/analyze?reference=0&store=0", body=b"fake pcap bytes")
    assert status == 202
    job = wait_job(server, body["job_id"])
    assert job["error"] is None and job["stages"][0] == "load"
    assert job["result"]["sessions"][0]["verdict"] == "FLAGGED"


def test_empty_upload_and_loader_errors_are_clean_json(server, monkeypatch):
    assert _post(server, "/api/analyze")[0] == 400
    pkg = types.ModuleType("crosslayer.capture"); pkg.__path__ = []
    tc = types.ModuleType("crosslayer.capture.traffic_capture")
    tc.load_pcap = mock.Mock(side_effect=ValueError("not a pcap"))
    fm = types.ModuleType("crosslayer.capture.flow_manager"); fm.create_flows = lambda p: {}
    for name, mod in (("crosslayer.capture", pkg), ("crosslayer.capture.traffic_capture", tc), ("crosslayer.capture.flow_manager", fm)):
        monkeypatch.setitem(sys.modules, name, mod)
    status, body = _post(server, "/api/analyze", body=b"junk")
    assert status == 202
    job = wait_job(server, body["job_id"])
    assert job["done"] and "not a pcap" in job["error"]


def test_unknown_routes_404(server):
    assert _post(server, "/api/nope")[0] == 404


def test_classic_page_is_gone():
    static = ROOT / "crosslayer" / "gui" / "static"
    assert not (static / "classic.html").exists() and not (static / "js" / "screens" / "placeholder.js").exists()
    hits = [p.name for p in static.rglob("*") if p.is_file() and p.suffix in (".html", ".js", ".css")
            and "classic" in p.read_text(encoding="utf-8")]
    assert hits == []


def test_server_binds_to_loopback_only(tmp_path):
    srv = create_server(tmp_path, port=0)
    try:
        assert srv.server_address[0] == "127.0.0.1"
    finally:
        srv.server_close()