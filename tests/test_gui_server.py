"""GUI server tests: static allowlist, header guards, jobs, run APIs."""

import json
import re
import threading
import time
import urllib.error
import urllib.request

import pytest

import changeling.gui.server as server_mod
from changeling.gui.server import create_server


@pytest.fixture
def server(tmp_path):
    srv = create_server(tmp_path / "gui", port=0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _post(base, path, body=None, headers=None, host=None):
    h = {"X-Requested-With": "dashboard"}
    h.update(headers or {})
    if host:
        h["Host"] = host
    req = urllib.request.Request(base + path, data=body if body is not None else b"", headers=h, method="POST")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _get(base, path, headers=None, host=None):
    """(status, body bytes, headers). Sends X-Requested-With unless headers={} is passed."""
    h = {"X-Requested-With": "dashboard"} if headers is None else dict(headers)
    if host:
        h["Host"] = host
    req = urllib.request.Request(base + path, headers=h)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as err:
        return err.code, err.read(), err.headers


def _get_json(base, path):
    status, body, _ = _get(base, path)
    return status, json.loads(body)


# ---------- static files ----------

@pytest.mark.parametrize("path", ["/static/../server.py", "/static/%2e%2e/service.py", "/static/..%2fserver.py",
                                  "/static/js/../../server.py", "/static//etc/passwd", "/static/classic.txt",
                                  "/static/", "/static/nope.js", "/static/%2e%2e%2fserver.py",
                                  "/static/..\\server.py", "/static/classic.html%00.js"])
def test_static_rejects_traversal_and_unknown(server, path):
    status, body, _ = _get(server, path)
    assert status == 404 and b"import" not in body and b"root:" not in body


def test_static_rejects_symlink_out_of_dir(tmp_path, monkeypatch):
    static = tmp_path / "static"
    static.mkdir()
    secret = tmp_path / "secret.js"
    secret.write_text("SECRET")
    (static / "evil.js").symlink_to(secret)
    (static / "ok.js").write_text("fine")
    monkeypatch.setattr(server_mod, "STATIC_DIR", static)
    assert server_mod.resolve_static("/static/evil.js") is None
    assert server_mod.resolve_static("/static/ok.js") == (static / "ok.js").resolve()


def test_static_serves_allowlisted_types(server):
    status, body, headers = _get(server, "/static/theme.css", headers={})
    assert status == 200 and headers["Content-Type"] == "text/css; charset=utf-8"
    assert _get(server, "/static/classic.html", headers={})[0] == 404          # removed in M3
    assert headers["X-Content-Type-Options"] == "nosniff"


def test_static_needs_good_host(server):
    assert _get(server, "/static/theme.css", headers={}, host="evil.example")[0] == 403


def test_api_get_requires_header(server):
    assert _get(server, "/api/report", headers={})[0] == 403
    assert _get(server, "/api/report")[0] == 404          # guarded first; no run yet -> no report
    assert _get(server, "/api/runs", headers={})[0] == 403


def test_root_serves_new_index(server):
    status, body, _ = _get(server, "/", headers={})
    assert status == 200 and b"Fingerprint Impersonation Detector" in body


def wait_job(base, job_id, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, job = _get_json(base, f"/api/jobs/{job_id}")
        assert status == 200, job
        if job["done"]:
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish")


# ---------- jobs ----------

def test_demo_job_over_http(server):
    status, body = _post(server, "/api/demo")
    assert status == 202
    job = wait_job(server, body["job_id"])
    assert job["error"] is None and job["stages"][-1] == "report" and len(job["result"]["sessions"]) == 22
    assert "load" not in job["stages"] and "remember" not in job["stages"]


def test_second_job_gets_409_without_reading_body(server, monkeypatch):
    import http.client
    from urllib.parse import urlparse

    gate, started = threading.Event(), threading.Event()
    real = server_mod.Dashboard.run_demo

    def slow_demo(self, *a, **kw):
        started.set()
        gate.wait(10)
        return real(self, *a, **kw)

    monkeypatch.setattr(server_mod.Dashboard, "run_demo", slow_demo)
    status, body = _post(server, "/api/demo")
    assert status == 202 and started.wait(5)
    try:
        port = urlparse(server).port
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "/api/analyze")
        conn.putheader("X-Requested-With", "dashboard")
        conn.putheader("Content-Length", "200000000")
        conn.endheaders()
        conn.send(b"0123456789")
        resp = conn.getresponse()                     # answers at once, without the 200 MB body
        assert resp.status == 409 and "already running" in json.loads(resp.read())["error"]
        conn.close()
        assert _post(server, "/api/verify")[0] == 409
        assert _post(server, "/api/demo")[0] == 409
    finally:
        gate.set()
    assert wait_job(server, body["job_id"])["error"] is None


def test_failed_analyze_cleans_upload(server, monkeypatch):
    import sys
    import tempfile
    import types
    from pathlib import Path
    from unittest import mock

    pkg = types.ModuleType("changeling.capture"); pkg.__path__ = []
    tc = types.ModuleType("changeling.capture.traffic_capture")
    tc.load_pcap = mock.Mock(side_effect=ValueError("not a pcap"))
    fm = types.ModuleType("changeling.capture.flow_manager"); fm.create_flows = lambda p: {}
    for name, mod in (("changeling.capture", pkg), ("changeling.capture.traffic_capture", tc), ("changeling.capture.flow_manager", fm)):
        monkeypatch.setitem(sys.modules, name, mod)
    before = set(Path(tempfile.gettempdir()).glob("fpd_*"))
    status, body = _post(server, "/api/analyze", body=b"junk")
    assert status == 202
    job = wait_job(server, body["job_id"])
    assert "not a pcap" in job["error"]
    assert set(Path(tempfile.gettempdir()).glob("fpd_*")) == before


def test_invalid_model_is_400(server):
    status, body = _post(server, "/api/demo?llm=1&model=../../x")
    assert status == 400 and body["error"] == "invalid model name"


def test_unknown_job_404(server):
    assert _get(server, "/api/jobs/doesnotexist")[0] == 404


# ---------- runs ----------

@pytest.fixture
def server_with_db_path(tmp_path):
    db_path = tmp_path / "gui.db"
    srv = create_server(tmp_path / "gui", port=0, results_db_path=db_path)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", db_path
    srv.shutdown()
    srv.server_close()


def _fake_analyze(monkeypatch, scenario_id="spoof_sni_host_mismatch"):
    import sys
    import types
    from unittest import mock

    from changeling.dataset.scenarios import build_scenarios

    bundles = list(next(s for s in build_scenarios() if s.scenario_id == scenario_id).bundles)
    pkg = types.ModuleType("changeling.capture"); pkg.__path__ = []
    tc = types.ModuleType("changeling.capture.traffic_capture"); tc.load_pcap = lambda path: ["pkt"] * 5
    fm = types.ModuleType("changeling.capture.flow_manager")
    fm.create_flows = lambda packets: {f"id{i}": f"flow{i}" for i in range(len(bundles))}
    for name, mod in (("changeling.capture", pkg), ("changeling.capture.traffic_capture", tc), ("changeling.capture.flow_manager", fm)):
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.setattr("changeling.fingerprinting.bundle.build_flow_fingerprint", mock.Mock(side_effect=list(bundles)))


def test_runs_empty_corpus_does_not_create_db(server_with_db_path):
    base, db_path = server_with_db_path
    status, body = _get_json(base, "/api/runs")
    assert status == 200 and body == {"current": None, "runs": [], "corpus": "missing", "running_job": None}
    assert not db_path.exists()
    assert _get(base, "/api/runs/current")[0] == 404


def test_current_run_after_demo(server):
    wait_job(server, _post(server, "/api/demo")[1]["job_id"])
    runs = _get_json(server, "/api/runs")[1]
    assert runs["current"]["run_id"] == "current" and runs["current"]["stored"] is False
    assert runs["current"]["source"] == "demo"
    status, view = _get_json(server, "/api/runs/current")
    assert status == 200 and view["stored"] is False
    assert len(view["sessions"]) == 22 and view["statistics"]["session_verdicts"]["FLAGGED"] == 6


def test_stored_run_listed_and_reopened(server_with_db_path, monkeypatch):
    base, db_path = server_with_db_path
    _fake_analyze(monkeypatch)
    job = wait_job(base, _post(base, "/api/analyze", body=b"pcap")[1]["job_id"])
    run_id = job["result"]["run_id"]
    assert job["error"] is None and len(run_id) == 32 and db_path.exists()
    runs = _get_json(base, "/api/runs")[1]
    assert runs["corpus"] == "ok" and runs["runs"][0]["run_id"] == run_id
    assert runs["current"] == {"run_id": run_id, "source": "upload.pcap",
                               "created_at": runs["runs"][0]["created_at"], "stored": True}
    assert {"flow_count", "session_count", "verdict_counts", "keylog_used", "summary_source"} <= set(runs["runs"][0])
    stored = _get_json(base, f"/api/runs/{run_id}")[1]
    current = _get_json(base, "/api/runs/current")[1]
    assert stored["stored"] is True and stored == current


def test_runs_listed_newest_first(server_with_db_path, monkeypatch):
    base, _ = server_with_db_path
    ids = []
    for _ in range(2):
        _fake_analyze(monkeypatch)
        ids.append(wait_job(base, _post(base, "/api/analyze", body=b"pcap")[1]["job_id"])["result"]["run_id"])
    assert [r["run_id"] for r in _get_json(base, "/api/runs")[1]["runs"]] == ids[::-1]


def test_run_ids_validated_and_unknown_404(server_with_db_path, monkeypatch):
    base, _ = server_with_db_path
    _fake_analyze(monkeypatch)
    wait_job(base, _post(base, "/api/analyze", body=b"pcap")[1]["job_id"])   # DB now exists
    for path in ("/api/runs/../../etc", "/api/runs/XYZ", "/api/runs/" + "0" * 32,
                 "/api/runs/" + "0" * 32 + "/csv?kind=flows", "/api/runs/%2e%2e"):
        status, body, _ = _get(base, path)
        assert status == 404, path


def test_flows_csv_download(server):
    wait_job(server, _post(server, "/api/demo")[1]["job_id"])
    status, body, headers = _get(server, "/api/runs/current/csv?kind=flows")
    assert status == 200 and headers["Content-Type"] == "text/csv; charset=utf-8"
    assert "attachment" in headers["Content-Disposition"] and "flows_current.csv" in headers["Content-Disposition"]
    assert body.decode().splitlines()[0].startswith("timestamp,flow_id,session_id")
    assert _get(server, "/api/runs/current/csv?kind=audit")[0] == 400       # moved to /api/audit-logs/<name>/csv
    assert _get(server, "/api/runs/current/csv?kind=bogus")[0] == 400
    assert _get(server, "/api/runs/current/csv")[0] == 400


def test_unreadable_db_reports_corpus_error(server_with_db_path):
    base, db_path = server_with_db_path
    db_path.write_bytes(b"not sqlite at all, just junk" * 10)
    status, body = _get_json(base, "/api/runs")
    assert status == 200 and body["corpus"].startswith("unreadable:") and body["runs"] == []
    status, body, _ = _get(base, "/api/runs/" + "a" * 32)
    assert status == 500 and b"results database unreadable" in body


# ---------- final-review fixes ----------

def test_report_is_404_before_any_run(server):
    status, body, _ = _get(server, "/api/report")
    assert status == 404 and b"no report" in body


def test_analyze_uses_display_name_not_upload_path(server_with_db_path, monkeypatch):
    base, _ = server_with_db_path
    _fake_analyze(monkeypatch)
    name = "../../dir/evil\x01<b>.pcapng"
    from urllib.parse import quote
    job = wait_job(base, _post(base, "/api/analyze?name=" + quote(name), body=b"pcap")[1]["job_id"])
    assert job["error"] is None
    runs = _get_json(base, "/api/runs")[1]
    assert runs["current"]["source"] == "evil<b>.pcapng" and runs["runs"][0]["source"] == "evil<b>.pcapng"
    _fake_analyze(monkeypatch)
    job = wait_job(base, _post(base, "/api/analyze?name=" + "x" * 300, body=b"pcap")[1]["job_id"])
    assert job["error"] is None
    assert len(_get_json(base, "/api/runs")[1]["current"]["source"]) == 128


def test_running_job_is_listed_in_runs(server, monkeypatch):
    gate, started = threading.Event(), threading.Event()
    real = server_mod.Dashboard.run_demo

    def slow_demo(self, *a, **kw):
        kw["progress"]("decide")
        started.set()
        gate.wait(10)
        return real(self, *a, **kw)

    monkeypatch.setattr(server_mod.Dashboard, "run_demo", slow_demo)
    body = _post(server, "/api/demo")[1]
    assert started.wait(5)
    try:
        running = _get_json(server, "/api/runs")[1]["running_job"]
        assert running["job_id"] == body["job_id"] and running["kind"] == "demo" and running["stage"] == "decide"
    finally:
        gate.set()
    wait_job(server, body["job_id"])
    assert _get_json(server, "/api/runs")[1]["running_job"] is None


def test_get_errors_are_json_500(server, monkeypatch):
    monkeypatch.setattr(server_mod.Dashboard, "list_runs", lambda self: 1 / 0)
    status, body, headers = _get(server, "/api/runs")
    assert status == 500 and headers["Content-Type"] == "application/json"
    assert "ZeroDivisionError" in json.loads(body)["error"]


def test_truncated_upload_is_rejected_and_not_analyzed(server, monkeypatch):
    import http.client
    import socket
    from urllib.parse import urlparse

    _fake_analyze(monkeypatch)
    sock = socket.create_connection(("127.0.0.1", urlparse(server).port), timeout=5)
    sock.sendall(b"POST /api/analyze HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Requested-With: dashboard\r\n"
                 b"Content-Length: 1000\r\n\r\n0123456789")
    sock.shutdown(socket.SHUT_WR)
    resp = http.client.HTTPResponse(sock)
    resp.begin()
    assert resp.status == 400 and "incomplete" in json.loads(resp.read())["error"]
    sock.close()
    assert _get_json(server, "/api/runs")[1]["current"] is None


def test_rejected_analyze_discards_pending_keylog(tmp_path):
    srv = create_server(tmp_path / "gui", port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        line = b"CLIENT_RANDOM " + b"aa" * 32 + b" " + b"bb" * 48 + b"\n"
        status, body = _post(base, "/api/keylog", body=line)
        other = _post(base, "/api/keylog", body=line)[1]["token"]       # another tab's upload
        assert status == 200
        pending = tmp_path / "gui" / f".pending_keylog_{body['token']}"
        assert pending.exists()
        assert _post(base, f"/api/analyze?keylog={body['token']}", body=b"")[0] == 400   # empty upload rejected
        assert not pending.exists()
        assert (tmp_path / "gui" / f".pending_keylog_{other}").exists()
    finally:
        srv.shutdown()
        srv.server_close()


# ---------- M3 Task 1: read-only DB for every GET ----------

def test_get_routes_never_modify_v1_db(server_with_db_path):
    from tests.test_results_db import make_v1_db
    base, db_path = server_with_db_path
    make_v1_db(db_path)
    before = db_path.read_bytes()
    status, runs = _get_json(base, "/api/runs")
    assert status == 200 and runs["corpus"] == "ok" and runs["runs"][0]["run_id"] == "oldrun"
    assert db_path.read_bytes() == before


def test_stored_v1_run_reopens_without_subscores(server_with_db_path):
    import sqlite3
    from tests.test_results_db import make_v1_db
    base, db_path = server_with_db_path
    make_v1_db(db_path)
    rid = "b" * 32
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE runs SET run_id=?", (rid,))
    conn.execute("UPDATE sessions SET run_id=?", (rid,))
    conn.commit()
    conn.close()
    before = db_path.read_bytes()
    status, view = _get_json(base, f"/api/runs/{rid}")
    assert status == 200 and view["sessions"][0]["subscores"] is None
    assert _get(base, f"/api/runs/{rid}/csv?kind=flows")[0] == 200
    assert db_path.read_bytes() == before


def test_internal_keyerror_is_500_not_404(server_with_db_path, monkeypatch):
    from tests.test_results_db import make_v1_db
    base, db_path = server_with_db_path
    make_v1_db(db_path)

    def boom(db, run_id):
        raise KeyError("drift_points")
    monkeypatch.setattr("changeling.reporting.run_view.build_stored_run_view", boom)
    status, body, _ = _get(base, "/api/runs/" + "c" * 32)
    assert status == 500 and b"error" in body


# ---------- M3 Task 2: hardening ----------

@pytest.mark.parametrize("value", ["../x", "1", "ABCDEF0123456789", "0123"])
def test_keylog_token_must_be_hex(server, value):
    status, body = _post(server, f"/api/analyze?keylog={value}", body=b"pcap")
    assert status == 400 and "key log" in body["error"]


def test_model_allows_namespace(server, monkeypatch):
    from changeling.gui.server import MODEL_RE
    assert MODEL_RE.match("library/qwen2.5:14b") and MODEL_RE.match("qwen2.5:14b")
    assert _post(server, "/api/demo?llm=1&model=a/../b")[0] == 400
    assert _post(server, "/api/demo?llm=1&model=/abs")[0] == 400


@pytest.mark.parametrize("path", ["/", "/static/theme.css", "/api/runs", "/nope"])
def test_security_headers_on_every_response(server, path):
    _, _, headers = _get(server, path)
    csp = headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert headers["X-Frame-Options"] == "DENY"


def test_verify_is_exclusive_with_jobs(server, monkeypatch):
    from changeling.gui.service import Dashboard
    gate = threading.Event()

    def slow_demo(self, *a, **kw):
        gate.wait(10)
        return {"run_id": "current"}
    monkeypatch.setattr(Dashboard, "run_demo", slow_demo)
    job = _post(server, "/api/demo")[1]["job_id"]
    try:
        assert _post(server, "/api/verify")[0] == 409
        assert _post(server, "/api/tamper-demo")[0] == 409
    finally:
        gate.set()
    wait_job(server, job)
    assert _post(server, "/api/verify")[0] == 200


# ---------- M3 Task 3: run-view extras, corpus, fingerprints, filtered CSV ----------

def _fake_analyze_bundles(monkeypatch, bundles):
    import sys
    import types
    from unittest import mock
    pkg = types.ModuleType("changeling.capture"); pkg.__path__ = []
    tc = types.ModuleType("changeling.capture.traffic_capture"); tc.load_pcap = lambda path: ["pkt"] * 5
    fm = types.ModuleType("changeling.capture.flow_manager")
    fm.create_flows = lambda packets: {f"id{i}": f"flow{i}" for i in range(len(bundles))}
    for name, mod in (("changeling.capture", pkg), ("changeling.capture.traffic_capture", tc), ("changeling.capture.flow_manager", fm)):
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.setattr("changeling.fingerprinting.bundle.build_flow_fingerprint", mock.Mock(side_effect=list(bundles)))


def _stored_runs(base, monkeypatch, n=1):
    ids = []
    for _ in range(n):
        _fake_analyze(monkeypatch)
        ids.append(wait_job(base, _post(base, "/api/analyze", body=b"pcap")[1]["job_id"])["result"]["run_id"])
    return ids


def test_run_view_carries_why_and_identities(server):
    from changeling.reporting.explanation import WHY_IT_MATTERS
    wait_job(server, _post(server, "/api/demo")[1]["job_id"])
    view = _get_json(server, "/api/runs/current")[1]
    assert view["why_it_matters"] == WHY_IT_MATTERS
    assert all(set(f["identities"]) == {"tcp_identity", "tls_identity", "http_identity"} for f in view["flows"])
    assert any(f["identities"]["tcp_identity"] for f in view["flows"])


def test_corpus_totals_and_mix(server_with_db_path, monkeypatch):
    base, _ = server_with_db_path
    ids = _stored_runs(base, monkeypatch, 2)
    status, corpus = _get_json(base, "/api/corpus")
    assert status == 200 and corpus["status"] == "ok"
    assert [r["run_id"] for r in corpus["runs"]] == ids                       # oldest first
    assert sum(corpus["verdict_totals"].values()) == sum(sum(r["verdict_counts"].values()) for r in corpus["runs"])
    assert corpus["failed_check_totals"]["sni_matches_host_header"] >= 2


def test_corpus_missing_db_is_not_created(server_with_db_path):
    base, db_path = server_with_db_path
    status, corpus = _get_json(base, "/api/corpus")
    assert status == 200 and corpus["status"] == "missing" and corpus["runs"] == []
    assert not db_path.exists()


def test_fingerprint_lookup(server_with_db_path, monkeypatch):
    base, _ = server_with_db_path
    ids = _stored_runs(base, monkeypatch, 2)
    flow = _get_json(base, f"/api/runs/{ids[0]}")[1]["flows"][0]
    from urllib.parse import quote
    status, body = _get_json(base, f"/api/fingerprints?layer=ja4&value={quote(flow['ja4'])}")
    assert status == 200 and body["truncated"] is False and len(body["rows"]) >= 2
    assert {"run_id", "verdict", "sni"} <= set(body["rows"][0])
    monkeypatch.setattr("changeling.gui.service.FINGERPRINT_LOOKUP_LIMIT", 1)
    status, body = _get_json(base, f"/api/fingerprints?layer=ja4&value={quote(flow['ja4'])}")
    assert len(body["rows"]) == 1 and body["truncated"] is True
    assert _get(base, "/api/fingerprints?layer=bundle&value=x")[0] == 400
    assert _get(base, "/api/fingerprints?layer=ja4&value=" + "a" * 129)[0] == 400
    assert _get_json(base, "/api/fingerprints?layer=ja4&value=never")[1]["rows"] == []


def test_fingerprint_lookup_missing_db(server_with_db_path):
    base, db_path = server_with_db_path
    assert _get_json(base, "/api/fingerprints?layer=ja4&value=x")[1] == {"rows": [], "truncated": False,
                                                                           "status": "missing"}
    assert not db_path.exists()


def test_filtered_csv_only_listed_flows(server, monkeypatch):
    from dataclasses import replace
    from changeling.dataset.scenarios import build_scenarios
    from changeling.reporting.csv_export import FLOW_CSV_COLUMNS
    bundles = list(next(s for s in build_scenarios() if s.scenario_id == "spoof_sni_host_mismatch").bundles)
    bundles = [replace(bundles[0], sni="=cmd|' /C calc'!A0")] + bundles[1:]
    _fake_analyze_bundles(monkeypatch, bundles)
    wait_job(server, _post(server, "/api/analyze?store=0", body=b"pcap")[1]["job_id"])
    flows = _get_json(server, "/api/runs/current")[1]["flows"]
    wanted = [flows[0]["flow_id"]]
    req = urllib.request.Request(server + "/api/runs/current/csv?kind=flows",
                                 data=json.dumps({"flow_ids": wanted}).encode(),
                                 headers={"X-Requested-With": "dashboard", "Content-Type": "application/json"},
                                 method="POST")
    with urllib.request.urlopen(req) as resp:
        lines = resp.read().decode().splitlines()
        assert resp.headers["Content-Type"] == "text/csv; charset=utf-8"
    assert lines[0] == ",".join(FLOW_CSV_COLUMNS) and len(lines) == 2
    assert "'=cmd" in lines[1]


@pytest.mark.parametrize("body", [b"not json", b'{"flow_ids": "x"}', b'{"flow_ids": [1]}', b"{}"])
def test_filtered_csv_rejects_bad_body(server, body):
    wait_job(server, _post(server, "/api/demo")[1]["job_id"])
    assert _post(server, "/api/runs/current/csv?kind=flows", body=body)[0] == 400


def test_filtered_csv_too_large_is_413(server):
    status, _ = _post(server, "/api/runs/current/csv?kind=flows", body=b"x",
                      headers={"Content-Length": str(5 * 1024 * 1024)})
    assert status == 413


# ---------- M3 Task 4: evaluation ----------

@pytest.fixture
def eval_server(tmp_path):
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    labels = tmp_path / "labels.yaml"
    labels.write_text(f"captures:\n  - name: real-chrome\n    pcap: {root / 'tests' / 'data' / 'foxio_ja4' / 'pcap' / 'browsers-x509.pcapng'}\n"
                      "    category: benign\n    targets: ['*']\n", encoding="utf-8")
    db_path = tmp_path / "eval.db"
    srv = create_server(tmp_path / "gui", port=0, results_db_path=db_path, labels_path=labels)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", labels, db_path
    srv.shutdown()
    srv.server_close()


def test_synthetic_evaluation_matches_demo(server):
    status, body = _get_json(server, "/api/evaluation?kind=synthetic")
    assert status == 200 and body["kind"] == "synthetic" and body["scenarios"] == 21
    assert (body["lenient"]["tp"], body["lenient"]["tn"], body["lenient"]["fp"], body["lenient"]["fn"]) == (12, 8, 0, 0)
    assert body["strict"]["fn"] == 6
    assert body["caveat"] == "Synthetic labeled scenarios: this checks the rule logic, not real-world accuracy."


def test_evaluation_unknown_kind_400(server):
    assert _get(server, "/api/evaluation?kind=x")[0] == 400


def test_real_evaluation_not_run_yet(eval_server):
    base, _, _ = eval_server
    assert _get_json(base, "/api/evaluation?kind=real") == (200, {"status": "not_run"})


def test_real_evaluation_job(eval_server):
    base, _, db_path = eval_server
    status, body = _post(base, "/api/evaluation/real")
    assert status == 202
    job = wait_job(base, body["job_id"], timeout=60)
    assert job["error"] is None and job["kind"] == "evaluation" and "load real-chrome" in job["stages"]
    status, ev = _get_json(base, "/api/evaluation?kind=real")
    assert ev["kind"] == "real" and ev["lenient"]["tn"] == 1 and ev["lenient"]["fp"] == 0
    cap = ev["captures"][0]
    assert cap["name"] == "real-chrome" and cap["flows"] == 3 and cap["error"] is None
    assert cap["verdicts"] and all(v[1] in ("CONSISTENT", "UNCERTAIN") for v in cap["verdicts"])
    assert ev["caveat"].startswith("All real captures come from one Linux laptop")
    assert ev["finished_at"]
    assert not db_path.exists()                                      # evaluation never writes the DB


def test_real_evaluation_bad_labels_is_400(eval_server):
    base, labels, _ = eval_server
    labels.write_text("captures: nope\n", encoding="utf-8")
    status, body = _post(base, "/api/evaluation/real")
    assert status == 400 and "captures" in body["error"]
    labels.unlink()
    status, body = _post(base, "/api/evaluation/real")
    assert status == 400 and "not found" in body["error"]


def test_real_evaluation_409_while_busy(eval_server, monkeypatch):
    from changeling.gui.service import Dashboard
    base, _, _ = eval_server
    gate = threading.Event()
    monkeypatch.setattr(Dashboard, "run_demo", lambda self, *a, **kw: gate.wait(10) and {})
    job = _post(base, "/api/demo")[1]["job_id"]
    try:
        assert _post(base, "/api/evaluation/real")[0] == 409
    finally:
        gate.set()
    wait_job(base, job)


# ---------- M3 Task 5: audit logs ----------

@pytest.fixture
def audit_server(tmp_path):
    srv = create_server(tmp_path / "gui", port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", tmp_path / "gui"
    srv.shutdown()
    srv.server_close()


def _write_log(path, n=3):
    from changeling.detection.audit_log import append_result
    from changeling.detection.session_grouping import group_into_sessions
    from changeling.detection.session_scoring import analyze_session
    from changeling.dataset.scenarios import build_scenarios
    for scenario in build_scenarios()[:n]:
        for session in group_into_sessions(list(scenario.bundles)):
            append_result(path, analyze_session(session))


def test_audit_logs_listing_excludes_copy_and_symlinks(audit_server, tmp_path):
    base, workdir = audit_server
    _write_log(workdir / "audit.jsonl")
    _write_log(workdir / "other.jsonl", 1)
    (workdir / "audit_tampered_copy.jsonl").write_text("x\n")
    (tmp_path / "outside.jsonl").write_text("{}\n")
    (workdir / "link.jsonl").symlink_to(tmp_path / "outside.jsonl")
    (workdir / "bad name.jsonl").write_text("{}\n")
    status, body = _get_json(base, "/api/audit-logs")
    assert status == 200 and [log["name"] for log in body["logs"]] == ["audit.jsonl", "other.jsonl"]
    assert body["logs"][0]["records"] == 3 and body["logs"][0]["bytes"] > 0 and body["logs"][0]["modified"]


@pytest.mark.parametrize("name", ["..%2Fx.jsonl", "a%2Fb.jsonl", "x.txt", "link.jsonl", "audit_tampered_copy.jsonl",
                                  "missing.jsonl"])
def test_audit_name_rejects_traversal(audit_server, tmp_path, name):
    base, workdir = audit_server
    _write_log(workdir / "audit.jsonl", 1)
    (tmp_path / "x.jsonl").write_text("{}\n")
    (workdir / "link.jsonl").symlink_to(tmp_path / "x.jsonl")
    assert _get(base, f"/api/audit-logs/{name}/records")[0] == 404
    assert _get(base, f"/api/audit-logs/{name}/csv")[0] == 404
    assert _post(base, f"/api/verify?log={name}")[0] == 404


def test_audit_records_malformed_line(audit_server):
    base, workdir = audit_server
    log = workdir / "audit.jsonl"
    _write_log(log, 2)
    lines = log.read_text().splitlines()
    log.write_text("\n".join([lines[0], "garbage{", *lines[1:]]) + "\n")
    status, body = _get_json(base, "/api/audit-logs/audit.jsonl/records")
    assert status == 200 and body["bad_lines"] == [2]
    assert [r["line"] for r in body["records"]] == [1, 3]
    assert body["records"][0]["verdict"] and body["records"][0]["hash"]
    status, verify = _post(base, "/api/verify?log=audit.jsonl")
    assert status == 200 and verify["ok"] is False and verify["bad_line"] == 2


def test_verify_named_log(audit_server):
    base, workdir = audit_server
    _write_log(workdir / "other.jsonl", 2)
    status, body = _post(base, "/api/verify?log=other.jsonl")
    assert status == 200 and body == {"ok": True, "bad_line": None, "records": 2, "log": "other.jsonl"}
    status, body = _post(base, "/api/tamper-demo?log=other.jsonl")
    assert status == 200 and body["ok"] is False and body["original_log_still_ok"] is True
    assert _post(base, "/api/verify")[1]["log"] == "audit.jsonl"     # default log, even before it exists


def test_audit_csv(audit_server):
    base, workdir = audit_server
    _write_log(workdir / "audit.jsonl", 2)
    status, body, headers = _get(base, "/api/audit-logs/audit.jsonl/csv")
    assert status == 200 and headers["Content-Type"] == "text/csv; charset=utf-8"
    assert body.decode().splitlines()[0].startswith("logged_at,kind,id") and len(body.decode().splitlines()) == 3


def test_audit_csv_malformed_is_400(audit_server):
    base, workdir = audit_server
    (workdir / "audit.jsonl").write_text("{}\nnot json\n")
    status, body, _ = _get(base, "/api/audit-logs/audit.jsonl/csv")
    assert status == 400 and b"line 2" in body


# ---------- M3 final review fixes ----------

@pytest.mark.parametrize("line", ['[1, 2]', '{"failed_checks": [1]}', '{"session_checks": [1]}', '"str"'])
def test_hostile_audit_line_is_line_numbered(audit_server, line):
    base, workdir = audit_server
    (workdir / "audit.jsonl").write_text('{"kind": "flow"}\n' + line + "\n", encoding="utf-8")
    status, body, _ = _get(base, "/api/audit-logs/audit.jsonl/csv")
    assert status == 400 and b"line 2" in body
    status, verify = _post(base, "/api/verify")
    assert status == 200 and verify["ok"] is False


def test_audit_invalid_utf8_is_line_numbered(audit_server):
    base, workdir = audit_server
    (workdir / "audit.jsonl").write_bytes(b'{"kind": "flow"}\n{"id": "\xff\xfe"}\n')
    status, body, _ = _get(base, "/api/audit-logs/audit.jsonl/csv")
    assert status == 400 and b"line 2" in body
    status, verify = _post(base, "/api/verify")
    assert status == 200 and verify["ok"] is False and verify["bad_line"] in (1, 2)


# ---------- M4: settings (/api/config) ----------

def _post_json(base, path, payload, headers=None):
    return _post(base, path, json.dumps(payload).encode(), headers={"Content-Type": "application/json", **(headers or {})})


def test_config_api_roundtrip(server):
    import changeling.gui.service as service_mod

    status, view = _get_json(server, "/api/config")
    assert status == 200 and len(view["fields"]) == 13
    status, view = _post_json(server, "/api/config", {"values": {"dns_weight": 0.5}})
    assert status == 200
    assert next(f for f in view["fields"] if f["name"] == "dns_weight")["effective"] == 0.5
    status, view = _get_json(server, "/api/config")
    assert next(f for f in view["fields"] if f["name"] == "dns_weight")["effective"] == 0.5
    assert "dns_weight: 0.5" in service_mod.DEFAULT_CONFIG_PATH.read_text()   # the redirected tmp copy


def test_config_api_rejects(server):
    assert _post(server, "/api/config", b"{}", headers={"X-Requested-With": ""})[0] == 403
    assert _get(server, "/api/config", headers={})[0] == 403
    assert _post(server, "/api/config", b"not json")[0] == 400
    assert _post(server, "/api/config", b"[1]")[0] == 400
    assert _post(server, "/api/config", b"x" * (70 * 1024))[0] == 413
    status, body = _post_json(server, "/api/config", {"values": {"tcp_weight": -1}})
    assert status == 400 and "tcp_weight" in body["error"]


def test_config_save_allowed_while_busy(server, monkeypatch):
    gate, started = threading.Event(), threading.Event()

    def slow_demo(self, *a, **kw):
        started.set()
        gate.wait(10)
        return {}

    monkeypatch.setattr(server_mod.Dashboard, "run_demo", slow_demo)
    assert _post(server, "/api/demo")[0] == 202 and started.wait(5)
    try:
        assert _post_json(server, "/api/config", {"values": {"tcp_weight": 2}})[0] == 200
    finally:
        gate.set()


# ---------- M4: labels in /api/runs and the stored CSV ----------

def _stored_run(base, monkeypatch):
    _fake_analyze(monkeypatch)
    return wait_job(base, _post(base, "/api/analyze", body=b"pcap")[1]["job_id"])["result"]["run_id"]


def test_runs_api_includes_label(server_with_db_path, monkeypatch):
    from changeling.storage.results_db import ResultsDB

    base, db_path = server_with_db_path
    run_id = _stored_run(base, monkeypatch)
    assert _get_json(base, "/api/runs")[1]["runs"][0]["label"] is None
    with ResultsDB(db_path) as db:
        db.set_label(run_id, "spoofed", category="sni-host")
    row = _get_json(base, "/api/runs")[1]["runs"][0]
    assert row["label"] == {"label": "spoofed", "category": "sni-host", "origin": "gui"}
    assert _get_json(base, f"/api/runs/{run_id}")[1]["label"]["label"] == "spoofed"
    assert _get_json(base, "/api/runs/current")[1]["label"]["label"] == "spoofed"   # current = that stored run


def test_stored_csv_has_label_columns(server_with_db_path, monkeypatch):
    from changeling.storage.results_db import ResultsDB

    base, db_path = server_with_db_path
    run_id = _stored_run(base, monkeypatch)
    header = _get(base, f"/api/runs/{run_id}/csv?kind=flows")[1].decode().splitlines()[0]
    assert not header.endswith("correct")
    with ResultsDB(db_path) as db:
        db.set_label(run_id, "spoofed")
    lines = _get(base, f"/api/runs/{run_id}/csv?kind=flows")[1].decode().splitlines()
    assert lines[0].endswith("actual_label,predicted_label,correct")
    assert lines[1].endswith("spoofed,spoofed,true") or lines[1].endswith("spoofed,spoofed,True")


# ---------- M4: Label run API ----------

def test_label_api(server_with_db_path, monkeypatch):
    from changeling.storage.results_db import ResultsDB

    base, db_path = server_with_db_path
    run_id = _stored_run(base, monkeypatch)
    path = f"/api/runs/{run_id}/label"
    status, row = _post_json(base, path, {"label": "spoofed", "category": "sni-host", "note": "<img src=x>"})
    assert status == 200 and row["label"] == "spoofed" and row["note"] == "<img src=x>" and row["origin"] == "gui"
    assert _post_json(base, path, {"label": "benign"})[1]["label"] == "benign"
    assert _post_json(base, path, {"label": None})[0] == 200
    with ResultsDB(db_path, read_only=True) as db:
        assert db.label(run_id) is None
    assert _post_json(base, path, {"label": "evil"})[0] == 400
    assert _post_json(base, path, {"label": "benign", "note": "x" * 501})[0] == 400
    assert _post(base, path, b"nope")[0] == 400
    assert _post_json(base, f"/api/runs/{'0' * 32}/label", {"label": "benign"})[0] == 404
    assert _post_json(base, path, {"label": "benign"}, headers={"X-Requested-With": ""})[0] == 403
    with ResultsDB(db_path) as db:
        db.set_label(run_id, "spoofed", origin="labels.yaml")
    status, body = _post_json(base, path, {"label": "benign"})
    assert status == 409 and "labels.yaml" in body["error"]
    assert _post_json(base, path, {"label": None})[0] == 409


def test_label_409_while_busy(server_with_db_path, monkeypatch):
    base, _ = server_with_db_path
    run_id = _stored_run(base, monkeypatch)
    gate, started = threading.Event(), threading.Event()
    monkeypatch.setattr(server_mod.Dashboard, "run_demo", lambda self, *a, **kw: (started.set(), gate.wait(10), {})[2])
    assert _post(base, "/api/demo")[0] == 202 and started.wait(5)
    try:
        assert _post_json(base, f"/api/runs/{run_id}/label", {"label": "benign"})[0] == 409
    finally:
        gate.set()


def test_label_creates_no_db_when_missing(server_with_db_path):
    base, db_path = server_with_db_path
    assert _post_json(base, f"/api/runs/{'a' * 32}/label", {"label": "benign"})[0] == 404
    assert not db_path.exists()


# ---------- M4: import labeled captures ----------

def test_import_api_job(eval_server, monkeypatch):
    base, labels, db_path = eval_server
    job = wait_job(base, _post(base, "/api/import-labeled")[1]["job_id"], timeout=60)
    assert job["error"] is None and job["kind"] == "import"
    assert job["result"]["imported"] == 1 and job["result"]["refreshed"] == 0 and job["result"]["errors"] == []
    runs = _get_json(base, "/api/runs")[1]["runs"]
    assert runs[0]["source"] == "real-chrome"
    assert runs[0]["label"] == {"label": "benign", "category": "real-chrome", "origin": "labels.yaml"}
    job = wait_job(base, _post(base, "/api/import-labeled")[1]["job_id"], timeout=60)
    assert job["result"]["refreshed"] == 1 and len(_get_json(base, "/api/runs")[1]["runs"]) == 1


def test_import_api_rejects(eval_server, monkeypatch):
    base, labels, _ = eval_server
    gate, started = threading.Event(), threading.Event()
    monkeypatch.setattr(server_mod.Dashboard, "run_demo", lambda self, *a, **kw: (started.set(), gate.wait(10), {})[2])
    assert _post(base, "/api/demo")[0] == 202 and started.wait(5)
    try:
        assert _post(base, "/api/import-labeled")[0] == 409
    finally:
        gate.set()
    labels.write_text("captures:\n  - name: x\n", encoding="utf-8")
    time.sleep(0.2)
    status, body = _post(base, "/api/import-labeled")
    assert status == 400 and "x" in body["error"]


# ---------- M4: evaluation from stored labels ----------

def test_corpus_evaluation_api(server_with_db_path, monkeypatch):
    from tests.test_results_db import make_v2_db
    from changeling.storage.results_db import ResultsDB

    base, db_path = server_with_db_path
    status, body = _get_json(base, "/api/evaluation?kind=corpus")
    assert status == 200 and body["status"] == "missing" and not db_path.exists()
    make_v2_db(db_path)
    before = db_path.read_bytes()
    assert _get_json(base, "/api/evaluation?kind=corpus")[1]["status"] == "no_labels"
    assert db_path.read_bytes() == before
    db_path.unlink()
    run_id = _stored_run(base, monkeypatch)
    with ResultsDB(db_path) as db:
        db.set_label(run_id, "spoofed")
    body = _get_json(base, "/api/evaluation?kind=corpus")[1]
    assert body["status"] == "ok" and body["kind"] == "corpus" and body["lenient"]["tp"] == 1
    assert body["runs"][0]["run_id"] == run_id and "one Linux laptop" in body["caveat"]


# ---------- M4: Build dataset ----------

def _post_raw(base, path, payload, headers=None):
    h = {"X-Requested-With": "dashboard", "Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(base + path, data=json.dumps(payload).encode(), headers=h, method="POST")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as err:
        return err.code, err.read(), err.headers


def test_dataset_api(server_with_db_path, monkeypatch):
    from changeling.storage.results_db import ResultsDB

    base, db_path = server_with_db_path
    status, body, _ = _post_raw(base, "/api/dataset", {})
    assert status == 404 and "no corpus" in json.loads(body)["error"] and not db_path.exists()
    run_id = _stored_run(base, monkeypatch)
    with ResultsDB(db_path) as db:
        db.set_label(run_id, "spoofed")
    before = db_path.read_bytes()
    status, body, headers = _post_raw(base, "/api/dataset", {"seed": 7, "test_fraction": 0.5})
    assert status == 200 and headers["Content-Type"].startswith("text/csv")
    assert re.match(r'attachment; filename="dataset_\d{8}-\d{6}\.csv"', headers["Content-Disposition"])
    assert body.decode().splitlines()[0].startswith("run_id,timestamp,flow_id")
    summary = json.loads(headers["X-Dataset-Summary"])
    assert summary["seed"] == 7 and summary["rows"] >= 1 and "columns" not in summary
    assert db_path.read_bytes() == before
    for bad in ({"test_fraction": 2}, {"seed": "x"}, {"include_unlabeled": "yes"}, [1]):
        assert _post_raw(base, "/api/dataset", bad)[0] == 400, bad
    assert _post_raw(base, "/api/dataset", {}, headers={"X-Requested-With": ""})[0] == 403


# ---------- M4: deferred server minors ----------

@pytest.mark.parametrize("path", ["/api/config", "/api/analyze", "/api/keylog", "/api/dataset", "/api/runs/" + "a" * 32 + "/csv?kind=flows"])
@pytest.mark.parametrize("value", ["-5", "abc"])
def test_bad_content_length_400(server, path, value):
    import http.client
    from urllib.parse import urlparse

    conn = http.client.HTTPConnection("127.0.0.1", urlparse(server).port, timeout=2)
    conn.putrequest("POST", path)
    conn.putheader("X-Requested-With", "dashboard")
    conn.putheader("Content-Length", value)
    conn.endheaders()
    resp = conn.getresponse()                       # answers within the 2 s timeout, never blocks a thread
    assert resp.status == 400 and "Content-Length" in json.loads(resp.read())["error"]
    conn.close()


def test_busy_message_names_kind(server, monkeypatch):
    gate, started = threading.Event(), threading.Event()
    monkeypatch.setattr(server_mod.Dashboard, "run_demo", lambda self, *a, **kw: (started.set(), gate.wait(10), {})[2])
    assert _post(server, "/api/demo")[0] == 202 and started.wait(5)
    try:
        status, body = _post(server, "/api/analyze", b"x")
        assert status == 409 and "demo" in body["error"] and "already running" in body["error"]
    finally:
        gate.set()


def test_audit_records_skip_partial_last_line(tmp_path):
    srv = create_server(tmp_path / "gui", port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        good = json.dumps({"kind": "session", "id": "s1", "verdict": "CONSISTENT", "hash": "h"})
        (tmp_path / "gui" / "audit.jsonl").write_text(good + "\n" + '{"kind": "session", "id": "s2", "ver')
        status, body = _get_json(base, "/api/audit-logs/audit.jsonl/records")
        assert status == 200 and len(body["records"]) == 1
        assert body["bad_lines"] == [] and body["pending_lines"] == 1
        status, csv_body, _ = _get(base, "/api/audit-logs/audit.jsonl/csv")
        assert status == 200 and len(csv_body.decode().splitlines()) == 2
        (tmp_path / "gui" / "audit.jsonl").write_text(good)       # complete record, no newline: kept
        assert len(_get_json(base, "/api/audit-logs/audit.jsonl/records")[1]["records"]) == 1
    finally:
        srv.shutdown()
        srv.server_close()


# ---------- live capture (M5), with the fake dumpcap ----------

import os
import sys
from pathlib import Path

FAKE_DUMPCAP = [sys.executable, str(Path(__file__).resolve().parent / "fake_dumpcap.py")]


@pytest.fixture
def live_server(tmp_path, monkeypatch):
    from scapy.all import rdpcap, wrpcap

    packets = rdpcap(str(Path(__file__).resolve().parent / "data" / "foxio_ja4" / "pcap" / "tls-handshake.pcapng"))
    half = len(packets) // 2
    srcs = []
    for n, chunk in enumerate((packets[:half], packets[half:])):
        path = tmp_path / f"src{n}.pcap"
        wrpcap(str(path), chunk)
        srcs.append(str(path))
    monkeypatch.setenv("FAKE_DUMPCAP_SOURCES", os.pathsep.join(srcs * 3))
    monkeypatch.setenv("FAKE_DUMPCAP_TICK", "0.2")
    monkeypatch.delenv("FAKE_DUMPCAP_MODE", raising=False)
    import changeling.gui.service as service_mod
    monkeypatch.setattr(service_mod, "LIVE_POLL_SECONDS", 0.05)
    db = tmp_path / "live.db"
    srv = create_server(tmp_path / "gui", port=0, results_db_path=db, dumpcap=FAKE_DUMPCAP)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", db, monkeypatch
    srv.dashboard.shutdown_live()
    srv.shutdown()
    srv.server_close()


def _live_body(**overrides):
    body = {"iface": "wlo1", "window_s": 10, "horizon_min": 10, "max_min": 1, "filter": "tcp or udp",
            "keylog_path": "", "store": True}
    body.update(overrides)
    return json.dumps(body).encode()


def _wait(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    return predicate()


def test_live_interfaces_and_readiness(live_server):
    base, _, monkeypatch = live_server
    status, body = _get_json(base, "/api/live/interfaces")
    assert status == 200 and {"name": "wlo1", "description": ""} in body["interfaces"]
    status, ready = _get_json(base, "/api/live/readiness?iface=wlo1")
    assert status == 200 and ready["ok"] is True and ready["problem"] is None
    monkeypatch.setenv("FAKE_DUMPCAP_MODE", "denied")
    status, ready = _get_json(base, "/api/live/readiness?iface=wlo1")
    assert ready["ok"] is False and ready["problem"] == "no_permission" and ready["fix_lines"]


@pytest.mark.parametrize("overrides, field", [({"window_s": 5}, "window_s"), ({"iface": "eth9"}, "iface"),
                                              ({"filter": "x" * 201}, "filter"), ({"horizon_min": 61}, "horizon_min"),
                                              ({"max_min": 0}, "max_min"), ({"store": "yes"}, "store")])
def test_live_start_validates(live_server, overrides, field):
    base, _, _ = live_server
    status, body = _post(base, "/api/live/start", _live_body(**overrides))
    assert status == 400 and field in body["error"]


def test_live_start_preview_stop_stores_one_run(live_server):
    base, db, _ = live_server
    status, body = _post(base, "/api/live/start", _live_body())
    assert status == 202 and body["job_id"]
    job_id = body["job_id"]
    status, busy = _post(base, "/api/demo")
    assert status == 409 and "live" in busy["error"]
    live = _wait(lambda: (lambda s: s if s and s.get("windows", 0) >= 1 else None)(_get_json(base, "/api/live/status")[1]))
    assert live["running"] is True and live["out_dir"]
    _, current = _get_json(base, "/api/runs/current")
    assert current["source"].startswith("LIVE preview · wlo1")
    _, runs = _get_json(base, "/api/runs")
    assert runs["running_job"]["kind"] == "live"

    status, body = _post(base, "/api/live/stop")
    assert status == 200 and body == {"stopping": True}
    job = _wait(lambda: (lambda j: j if j["done"] else None)(_get_json(base, f"/api/jobs/{job_id}")[1]), timeout=10)
    assert job["error"] is None, job["error"]
    _, current = _get_json(base, "/api/runs/current")
    assert current["source"].startswith("live wlo1 ")
    from changeling.storage.results_db import ResultsDB
    with ResultsDB(db, read_only=True) as stored:
        assert len(stored.runs()) == 1
    _, live = _get_json(base, "/api/live/status")
    assert live["running"] is False
    assert Path(live["out_dir"], "capture.pcap").is_file()


def test_live_stop_with_nothing_running(live_server):
    base, _, _ = live_server
    status, _ = _post(base, "/api/live/stop")
    assert status == 409


def test_live_start_bad_filter_is_400_with_dumpcaps_message(live_server):
    base, _, monkeypatch = live_server
    monkeypatch.setenv("FAKE_DUMPCAP_MODE", "badfilter")
    status, body = _post(base, "/api/live/start", _live_body(filter="tcp port nope"))
    assert status == 400 and "Invalid capture filter" in body["error"]
    _, runs = _get_json(base, "/api/runs")
    assert runs["running_job"] is None


@pytest.mark.parametrize("method, path", [("GET", "/api/live/readiness"), ("GET", "/api/live/interfaces"),
                                          ("GET", "/api/live/status"), ("POST", "/api/live/start"),
                                          ("POST", "/api/live/stop")])
def test_live_endpoints_need_the_header(live_server, method, path):
    base, _, _ = live_server
    if method == "GET":
        status, _, _ = _get(base, path, headers={})
    else:
        req = urllib.request.Request(base + path, data=b"{}", method="POST")
        try:
            status = urllib.request.urlopen(req).status
        except urllib.error.HTTPError as err:
            status = err.code
    assert status == 403


def test_two_concurrent_live_starts_leave_one_stoppable_capture(live_server):
    base, _, _ = live_server
    results = []
    barrier = threading.Barrier(2)

    def start():
        barrier.wait()
        results.append(_post(base, "/api/live/start", _live_body()))

    threads = [threading.Thread(target=start) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(status for status, _ in results) == [202, 409]
    job_id = next(body["job_id"] for status, body in results if status == 202)
    _, live = _get_json(base, "/api/live/status")
    assert live["running"] is True
    assert _post(base, "/api/live/stop")[0] == 200
    job = _wait(lambda: (lambda j: j if j["done"] else None)(_get_json(base, f"/api/jobs/{job_id}")[1]), timeout=10)
    assert job["error"] is None


def test_live_folders_never_collide(tmp_path):
    from changeling.gui.service import Dashboard

    dash = Dashboard(tmp_path / "gui", dumpcap=FAKE_DUMPCAP)
    first, second = dash._new_live_folder(), dash._new_live_folder()
    assert first != second and first.parent == second.parent == tmp_path / "gui" / "live"


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_live_folder_is_owner_only(tmp_path):
    """It will hold raw packets of the user's own traffic."""
    from changeling.gui.service import Dashboard

    old = os.umask(0o022)
    try:
        folder = Dashboard(tmp_path / "gui", dumpcap=FAKE_DUMPCAP)._new_live_folder()
    finally:
        os.umask(old)
    assert folder.stat().st_mode & 0o777 == 0o700


# ---- live capture: small behaviours ----

def _dashboard(tmp_path, **kw):
    from changeling.gui.service import Dashboard

    return Dashboard(tmp_path / "gui", results_db_path=tmp_path / "r.db", dumpcap=FAKE_DUMPCAP, **kw)


def test_live_keylog_path_is_expanded_and_must_be_a_full_path(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    dash = _dashboard(tmp_path)
    body = json.loads(_live_body(keylog_path=" ~/keys.log "))
    assert dash.validate_live_request(body)["keylog_path"] == str(tmp_path / "keys.log")
    with pytest.raises(ValueError, match="full path"):
        dash.validate_live_request(json.loads(_live_body(keylog_path="keys.log")))
    assert dash.validate_live_request(json.loads(_live_body()))["keylog_path"] is None


def test_live_captures_go_to_the_given_live_root(tmp_path):
    dash = _dashboard(tmp_path, live_root=tmp_path / "data" / "live")
    assert dash._new_live_folder().parent == tmp_path / "data" / "live"


def test_gui_command_shares_the_clis_live_folder(tmp_path, monkeypatch):
    from changeling import paths
    from changeling.gui import server as gui_server

    seen = {}

    def fake_create(workdir, port, **kwargs):
        seen.update(workdir=workdir, **kwargs)
        raise paths.PathsError("stop here")

    monkeypatch.setattr(gui_server, "create_server", fake_create)
    assert gui_server.main(["--no-browser"]) == 2
    assert seen["live_root"] == paths.live_dir()
    seen.clear()
    assert gui_server.main(["--no-browser", "--workdir", str(tmp_path / "w")]) == 2
    assert seen.get("live_root") is None           # an explicit workdir keeps everything inside it


def test_live_start_with_an_unreadable_results_db_fails_before_capturing(live_server):
    base, db, _ = live_server
    db.write_bytes(b"this is not a sqlite database, " * 40)
    status, body = _post(base, "/api/live/start", _live_body())
    assert status == 400 and "untick" in body["error"]
    assert _get_json(base, "/api/live/status")[1] == {"running": False}
    assert not list((db.parent / "gui" / "live").glob("*")) if (db.parent / "gui" / "live").exists() else True
    status, body = _post(base, "/api/live/start", _live_body(store=False))      # without storing it works
    assert status == 202
    assert _post(base, "/api/live/stop")[0] == 200
    _wait(lambda: (lambda j: j if j["done"] else None)(_get_json(base, f"/api/jobs/{body['job_id']}")[1]), timeout=10)


def test_live_status_carries_the_running_captures_settings(tmp_path):
    dash = _dashboard(tmp_path)
    work = dash.begin_live("wlo1", 10, 5, 1, "tcp port 443", None, False)
    try:
        assert dash.live_status()["params"] == {"iface": "wlo1", "window_s": 10, "horizon_min": 5, "max_min": 1,
                                                "filter": "tcp port 443", "keylog_path": "", "store": False}
    finally:
        work.cancel()


def test_a_cancelled_live_start_leaves_no_folder(tmp_path):
    dash = _dashboard(tmp_path)
    work = dash.begin_live("wlo1", 10, 5, 1, "tcp or udp", None, False)
    work.cancel()
    assert list((tmp_path / "gui" / "live").iterdir()) == []


def test_a_failed_final_analysis_says_where_the_capture_is(tmp_path, monkeypatch):
    dash = _dashboard(tmp_path)
    work = dash.begin_live("wlo1", 10, 5, 1, "tcp or udp", None, False)
    monkeypatch.setattr(dash, "run_analyze", lambda *a, **k: (_ for _ in ()).throw(ValueError("analysis broke.")))
    dash.stop_live()
    with pytest.raises(RuntimeError) as error:
        work(None)
    folder = next((tmp_path / "gui" / "live").iterdir())
    assert "analysis broke." in str(error.value) and str(folder / "capture.pcap") in str(error.value)
