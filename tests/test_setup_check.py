"""`changeling setup`: a read-only report of what works on this machine."""

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from changeling import setup_check
from changeling.capture.live import Readiness
from changeling.cli import main

LABELS = ["Python", "changeling", "Data folder", "Config file", "zstd certificates", "Root store", "Live capture",
          "Local LLM (Ollama)"]


def _not_ready():
    return Readiness(ok=False, problem="dumpcap_missing", detail="dumpcap was not found",
                     fix_lines=["install wireshark-cli", "log in again"], platform="Arch Linux")


def test_collect_lists_every_line_in_order():
    lines = setup_check.collect(probe_ollama=lambda: (True, "ready, model qwen2.5:14b pulled"),
                                readiness=lambda: Readiness(ok=True, problem=None, detail="Ready to capture on lo."))
    assert [line.label for line in lines] == LABELS
    by_label = {line.label: line for line in lines}
    assert by_label["Python"].ok is True
    assert by_label["Live capture"].ok is True
    assert by_label["Local LLM (Ollama)"].ok is True


def test_everything_optional_missing_is_reported_plainly():
    lines = setup_check.collect(probe_ollama=lambda: (None, "not reachable at http://127.0.0.1:11434"),
                                readiness=_not_ready, zstd_available=False)
    by_label = {line.label: line for line in lines}
    for label in ("Python", "changeling", "Data folder", "Config file"):
        assert by_label[label].ok is True
    assert by_label["zstd certificates"].ok is None
    assert by_label["Live capture"].ok is False
    assert by_label["Live capture"].fixes == ("install wireshark-cli", "log in again")
    assert by_label["Local LLM (Ollama)"].ok is None
    text = setup_check.render(lines)
    assert "[ok] Python" in text
    assert "[!!] Live capture" in text
    assert "[--] Local LLM (Ollama)" in text
    assert "install wireshark-cli" in text
    assert "Traceback" not in text


def test_a_probe_that_raises_becomes_a_line_not_a_crash():
    def broken():
        raise RuntimeError("dumpcap exploded")

    lines = setup_check.collect(probe_ollama=broken, readiness=broken)
    by_label = {line.label: line for line in lines}
    assert by_label["Live capture"].ok is False and "dumpcap exploded" in by_label["Live capture"].detail
    assert by_label["Local LLM (Ollama)"].ok is None


def _closed_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_ollama_status_unreachable():
    host = f"http://127.0.0.1:{_closed_port()}"
    ok, detail = setup_check.ollama_status(host, "qwen2.5:14b", timeout=2.0)
    assert ok is None
    assert detail == f"not reachable at {host} (optional: only --llm needs it)"


@pytest.fixture
def fake_ollama():
    class Handler(BaseHTTPRequestHandler):
        models = ["llama3.1:latest"]

        def do_GET(self):
            body = json.dumps({"models": [{"name": name} for name in self.models]}).encode()
            self.send_response(200 if self.path == "/api/tags" else 404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield Handler, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_ollama_status_model_not_pulled(fake_ollama):
    _, host = fake_ollama
    ok, detail = setup_check.ollama_status(host, "qwen2.5:14b")
    assert ok is None
    assert detail == f"running at {host}, but model qwen2.5:14b is not pulled (ollama pull qwen2.5:14b)"


def test_ollama_status_ready(fake_ollama):
    handler, host = fake_ollama
    handler.models = ["qwen2.5:14b"]
    assert setup_check.ollama_status(host, "qwen2.5:14b") == (True, f"running at {host}, model qwen2.5:14b pulled")


def test_setup_command_exits_zero_even_when_optional_parts_are_missing(monkeypatch, capsys):
    monkeypatch.setattr(setup_check, "capture_readiness_here", _not_ready)
    monkeypatch.setattr(setup_check, "ollama_here", lambda: (None, "not reachable"))
    assert main(["setup"]) == 0
    out = capsys.readouterr().out
    assert "[ok] Python" in out and "[!!] Live capture" in out and "Traceback" not in out
    assert "Analysing capture files works." in out


def test_gui_subcommand_passes_its_arguments_to_the_server(monkeypatch):
    seen = {}

    def fake_main(argv):
        seen["argv"] = argv
        return 0

    monkeypatch.setattr("changeling.gui.server.main", fake_main)
    assert main(["gui", "--port", "9001", "--workdir", "somewhere", "--no-browser"]) == 0
    assert seen["argv"] == ["--port", "9001", "--workdir", "somewhere", "--no-browser"]
    assert main(["gui"]) == 0
    assert seen["argv"] == []


def test_setup_reports_the_config_path_without_creating_it(tmp_path, monkeypatch):
    """`setup` is read-only: it must not seed the per-user configuration."""
    from changeling import paths

    monkeypatch.setenv("CHANGELING_HOME", str(tmp_path / "fresh"))
    lines = setup_check.collect(probe_ollama=lambda: (None, "x"), readiness=_not_ready)
    config = {line.label: line for line in lines}["Config file"]
    assert str(paths.config_file()) in config.detail and "created on first use" in config.detail
    assert not (tmp_path / "fresh").exists()


def test_setup_says_when_the_data_folder_cannot_be_written(tmp_path, monkeypatch):
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("CHANGELING_HOME", str(blocker / "below"))
    lines = setup_check.collect(probe_ollama=lambda: (None, "x"), readiness=_not_ready)
    data = {line.label: line for line in lines}["Data folder"]
    assert data.ok is False and "cannot be created or written" in data.detail
    assert any("CHANGELING_HOME" in fix for fix in data.fixes)


def test_setup_data_folder_ok_when_it_can_be_created(tmp_path, monkeypatch):
    monkeypatch.setenv("CHANGELING_HOME", str(tmp_path / "fresh"))
    lines = setup_check.collect(probe_ollama=lambda: (None, "x"), readiness=_not_ready)
    assert {line.label: line for line in lines}["Data folder"].ok is True
    assert not (tmp_path / "fresh").exists()


def test_local_ollama_is_asked_directly_not_through_a_proxy(monkeypatch):
    """http_proxy must not swallow a request to 127.0.0.1 (the proxy would
    answer for its own localhost, or refuse)."""
    import http.server
    import threading

    from changeling.explanation.llm_explainer import OllamaClient

    class Handler(http.server.BaseHTTPRequestHandler):
        def _send(self, body):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._send(b'{"models": [{"name": "qwen2.5:14b"}]}')

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self._send(b'{"message": {"content": "{}"}}')

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        host = f"http://127.0.0.1:{server.server_address[1]}"
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")      # discard port: nothing listens
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        assert setup_check.ollama_status(host, "qwen2.5:14b")[0] is True
        assert OllamaClient(host, timeout=5).chat({"model": "x"}) == {"message": {"content": "{}"}}
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# root store line (certificate chain validation)
# ---------------------------------------------------------------------------

def _roots(version="2026.07.22", date=None):
    import datetime

    from changeling.fingerprinting.cert_chain import RootStore
    from tests.chain_fixtures import make_hierarchy

    date = datetime.date(2026, 7, 22) if date is None and version == "2026.07.22" else date
    return RootStore.from_certificates([make_hierarchy().root], version=version, date=date)


def _root_line(**kwargs):
    import datetime

    kwargs.setdefault("today", datetime.date(2026, 11, 11))
    lines = setup_check.collect(probe_ollama=lambda: (None, "off"), readiness=_not_ready, **kwargs)
    return {line.label: line for line in lines}["Root store"]


def test_setup_reports_the_root_store():
    line = _root_line(roots=_roots)
    assert line.ok is True
    assert "certifi 2026.07.22" in line.detail and "1 trusted root" in line.detail


def test_setup_warns_when_the_root_list_is_over_a_year_old():
    import datetime

    line = _root_line(roots=_roots, today=datetime.date(2027, 7, 23))
    assert line.ok is None and "more than a year old" in line.detail
    assert any("certifi" in fix and "upgrade" in fix for fix in line.fixes)
    assert _root_line(roots=_roots, today=datetime.date(2027, 7, 22)).ok is True      # day 365: still inside


def test_setup_root_list_without_a_date():
    line = _root_line(roots=lambda: _roots(version="custom-build"))
    assert line.ok is None and "not judged" in line.detail


def test_setup_without_certifi():
    line = _root_line(roots=lambda: None)
    assert line.ok is None and "chain check not judged" in line.detail
    assert "Traceback" not in setup_check.render([line])

    def broken():
        raise RuntimeError("boom")

    assert _root_line(roots=broken).ok is None
