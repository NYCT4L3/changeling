"""Frontend checks: JS unit tests (Node), forbidden HTML-injection APIs, themes, shell."""

import re
import shutil
import subprocess
from typing import Optional
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "changeling" / "gui" / "static"
FORBIDDEN = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "DOMParser",
             "createContextualFragment", "setHTMLUnsafe", "parseHTMLUnsafe", "srcdoc")


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_unit_tests():
    files = sorted(str(p) for p in (ROOT / "tests" / "js").glob("*.test.mjs"))
    assert files
    result = subprocess.run(["node", "--test", *files], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-2000:]


def test_static_never_uses_html_injection_apis():
    hits = []
    for path in sorted(STATIC.rglob("*")):
        if path.suffix in (".js", ".html"):
            text = path.read_text(encoding="utf-8")
            hits += [f"{path.relative_to(STATIC)}: {token}" for token in FORBIDDEN if token in text]
    assert hits == []


# ---------- themes ----------

THEME_CSS = STATIC / "theme.css"
SVG_NS = "http://www.w3.org/2000/svg"   # a namespace identifier, never fetched
REQUIRED_TOKENS = {"--bg", "--panel", "--panel-2", "--line", "--text", "--muted", "--accent", "--ok", "--warn",
                   "--bad", "--unk", "--mag", "--ok-text", "--warn-text", "--bad-text", "--unk-text",
                   "--fail-bg", "--fail-fg"}


def _contrast_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_contrast", ROOT / "scripts" / "check_contrast.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_theme_defines_every_token():
    themes = _contrast_module().parse_themes(THEME_CSS.read_text(encoding="utf-8"))
    assert set(themes) == {"dark", "light", "cyberpunk", "matrix"}
    for name, tokens in themes.items():
        assert REQUIRED_TOKENS <= set(tokens), (name, REQUIRED_TOKENS - set(tokens))
        for token in REQUIRED_TOKENS:
            assert re.fullmatch(r"#[0-9a-fA-F]{6}", tokens[token]), (name, token, tokens[token])


def test_every_theme_passes_wcag_aa():
    cc = _contrast_module()
    assert cc.failures(cc.parse_themes(THEME_CSS.read_text(encoding="utf-8"))) == []


def test_contrast_math():
    cc = _contrast_module()
    assert round(cc.contrast("#000000", "#ffffff"), 1) == 21.0
    assert round(cc.contrast("#777777", "#ffffff"), 2) == 4.48
    assert cc.contrast("#ffffff", "#000000") == cc.contrast("#000000", "#ffffff")


def test_failures_reports_a_bad_pair():
    cc = _contrast_module()
    tokens = {t: "#000000" for t in REQUIRED_TOKENS} | {"--bg": "#ffffff", "--panel": "#ffffff", "--fail-fg": "#ffffff",
                                                       "--muted": "#eeeeee"}
    assert any("--muted" in f and "--bg" in f for f in cc.failures({"light": tokens}))


def test_font_is_vendored_and_referenced_locally():
    css = THEME_CSS.read_text(encoding="utf-8")
    face = css.split("@font-face")[1].split("}")[0]
    assert "url(" in face and "http" not in face and "fonts/ChakraPetch-SemiBold.woff2" in face
    assert (STATIC / "fonts" / "ChakraPetch-SemiBold.woff2").read_bytes()[:4] == b"wOF2"
    assert (STATIC / "fonts" / "OFL.txt").exists()


def test_no_external_urls_in_static():
    hits = [f"{p.relative_to(STATIC)}" for p in STATIC.rglob("*") if p.suffix in (".html", ".js", ".css")
            and re.search(r"https?://", p.read_text(encoding="utf-8").replace(SVG_NS, ""))]
    assert hits == []


def test_reduced_motion_is_respected():
    assert "prefers-reduced-motion: reduce" in THEME_CSS.read_text(encoding="utf-8")


# ---------- shell ----------

def test_index_shell_has_seven_screens_and_four_themes():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert "<title>CH4NG3L1NG · Fingerprint Impersonation Detector</title>" in html
    for name in ("Run", "Overview", "Sessions", "Flows", "History", "Evaluation", "Audit"):
        assert f">{name}<" in html, name
    for theme in ("light", "dark", "cyberpunk", "matrix"):
        assert f'value="{theme}"' in html
    head = html.split("</head>")[0]
    assert head.index("theme-boot.js") < head.index("theme.css")          # theme applied before first paint
    assert 'type="module" src="/static/js/app.js"' in html
    assert 'role="alert"' in html
    assert html.count('aria-label="') >= 7 + 1   # nav links keep a name when the sidebar collapses to icons


HOSTILE = "<img src=x onerror=alert(1)>"


@pytest.fixture
def live_server_after_hostile_run(tmp_path, monkeypatch):
    """A real server whose current run came from a capture named like an XSS
    payload (the file name becomes the run's `source`, shown in the header
    and the Overview meta line)."""
    import threading
    from http.server import ThreadingHTTPServer

    from changeling.gui.jobs import JobRunner
    from changeling.gui.server import make_handler
    from changeling.gui.service import Dashboard
    from tests.test_gui_server import _fake_analyze

    import json
    from dataclasses import replace

    from changeling.dataset.scenarios import build_scenarios
    from tests.test_gui_server import _fake_analyze_bundles

    bundles = list(next(s for s in build_scenarios() if s.scenario_id == "spoof_sni_host_mismatch").bundles)
    _fake_analyze_bundles(monkeypatch, [replace(b, sni=HOSTILE, user_agent=HOSTILE) for b in bundles])
    dash = Dashboard(tmp_path / "gui", results_db_path=tmp_path / "gui.db")
    dash.run_analyze(tmp_path / f"{HOSTILE}.pcap", store=False)
    (tmp_path / "gui" / "hostile.jsonl").write_text(json.dumps(
        {"logged_at": "2026-11-06T00:00:00+00:00", "kind": "flow", "id": HOSTILE, "verdict": "FLAGGED", "score": 40,
         "failed_checks": [HOSTILE], "prev_hash": "0", "hash": HOSTILE}) + "\n", encoding="utf-8")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(dash, JobRunner()))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _dump_dom(url: str, tmp_path, console: Optional[list] = None) -> str:
    """The rendered DOM. `console`: if given, receives Chromium's console
    error lines (uncaught exceptions, CSP violations)."""
    result = subprocess.run(
        ["chromium", "--headless", "--disable-gpu", "--no-sandbox", "--no-first-run", "--enable-logging=stderr",
         f"--user-data-dir={tmp_path / 'chromium'}", "--virtual-time-budget=8000", "--dump-dom", url],
        capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, result.stderr[-2000:]
    if console is not None:
        console += [line for line in result.stderr.splitlines()
                    if "CONSOLE" in line and ("Uncaught" in line or "Content Security Policy" in line or "Error" in line)]
    return result.stdout


@pytest.mark.skipif(shutil.which("chromium") is None, reason="chromium not installed")
def test_overview_renders_in_headless_chromium(live_server_after_hostile_run, tmp_path):
    dom = _dump_dom(live_server_after_hostile_run + "/?theme=matrix#/overview", tmp_path)
    assert 'data-theme="matrix"' in dom
    assert "judged session" in dom and ("!! FLAGGED" in dom or "[ok] CONSISTENT" in dom)
    assert "&lt;img src=x onerror=alert(1)&gt;" in dom      # hostile text shown as text ...
    assert "<img" not in dom                                 # ... and never became an element
    for name in ("Sessions", "Flows", "History", "Evaluation", "Audit"):
        assert name in dom
    assert "Score per session" in dom and "Flows over time" in dom


@pytest.mark.skipif(shutil.which("chromium") is None, reason="chromium not installed")
def test_run_screen_resumes_a_running_job(tmp_path, monkeypatch):
    """Reloading (or coming back to) the Run screen while a job runs shows its stages and disables the buttons."""
    import threading

    import changeling.gui.server as server_mod
    from changeling.gui.server import create_server
    from tests.test_gui_server import _post

    gate = threading.Event()

    def slow_demo(self, *a, **kw):
        kw["progress"]("decide")
        gate.wait(60)
        return {}

    monkeypatch.setattr(server_mod.Dashboard, "run_demo", slow_demo)
    srv = create_server(tmp_path / "gui", port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        assert _post(base, "/api/demo")[0] == 202
        dom = _dump_dom(base + "/#/run", tmp_path)
        assert "(running)" in dom and "Decide" in dom
        assert re.search(r"<button[^>]*disabled[^>]*>Run demo</button>", dom)
    finally:
        gate.set()
        srv.shutdown()
        srv.server_close()


@pytest.mark.skipif(shutil.which("chromium") is None, reason="chromium not installed")
@pytest.mark.parametrize("route,expect", [
    ("#/sessions", "Layers of the worst flow"), ("#/flows", "Export CSV"), ("#/flows?verdict=FLAGGED", "of"),
    ("#/history", "History"), ("#/evaluation?tab=synthetic", "TP 11"), ("#/audit?log=hostile.jsonl", "Verify chain")])
def test_every_screen_renders_hostile_run_as_text(live_server_after_hostile_run, tmp_path, route, expect):
    console = []
    dom = _dump_dom(f"{live_server_after_hostile_run}/{route}", tmp_path, console)
    assert expect in dom, route
    assert "<img" not in dom
    assert console == []


def test_no_m4_placeholders_left():
    for path in STATIC.rglob("*"):
        if path.suffix in (".html", ".js"):
            assert "arrives in M4" not in path.read_text(encoding="utf-8"), path


@pytest.mark.skipif(shutil.which("chromium") is None, reason="chromium not installed")
def test_history_m4_tools_render_hostile_label_as_text(tmp_path, monkeypatch):
    """A stored run labeled with an XSS-shaped category: History shows it as
    text, the Label run / Build dataset forms and the Settings drawer shell
    load, and nothing logs a console error or CSP violation."""
    import threading
    from http.server import ThreadingHTTPServer

    from changeling.gui.jobs import JobRunner
    from changeling.gui.server import make_handler
    from changeling.gui.service import Dashboard
    from changeling.storage.results_db import ResultsDB
    from tests.test_gui_server import _fake_analyze

    _fake_analyze(monkeypatch)
    dash = Dashboard(tmp_path / "gui", results_db_path=tmp_path / "gui.db")
    dash.run_analyze(tmp_path / "cap.pcap")
    with ResultsDB(tmp_path / "gui.db") as db:
        db.set_label(db.latest_run_id(), "spoofed", category=HOSTILE[:60], note=HOSTILE)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(dash, JobRunner()))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        console = []
        dom = _dump_dom(f"http://127.0.0.1:{srv.server_address[1]}/#/history", tmp_path, console)
        assert "spoofed · &lt;img" in dom and "<img" not in dom
        assert 'aria-label="Label run"' in dom and 'aria-label="Build dataset"' in dom
        assert 'id="settings"' in dom and "arrives in M4" not in dom
        assert console == []
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.skipif(shutil.which("chromium") is None, reason="chromium not installed")
def test_run_screen_shows_the_live_capture_panel(tmp_path, monkeypatch):
    """M5: the Live capture panel renders (fake dumpcap: ready, one interface) with no console/CSP error."""
    import sys
    import threading

    from changeling.gui.server import create_server

    monkeypatch.delenv("FAKE_DUMPCAP_MODE", raising=False)
    fake = [sys.executable, str(Path(__file__).resolve().parent / "fake_dumpcap.py")]
    srv = create_server(tmp_path / "gui", port=0, dumpcap=fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        console = []
        dom = _dump_dom(f"http://127.0.0.1:{srv.server_address[1]}/#/run", tmp_path, console)
        assert "Live capture" in dom and "Start live capture" in dom
        assert "Ready to capture on" in dom
        assert re.search(r'<option value="wlo1">wlo1</option>', dom)
        assert console == []
    finally:
        srv.shutdown()
        srv.server_close()


def _body_rule(theme):
    css = THEME_CSS.read_text(encoding="utf-8")
    start = css.index(f':root[data-theme="{theme}"] body {{')
    return css[start:css.index("}", start)]


def test_decorated_theme_backgrounds_are_fixed_to_the_viewport():
    """html/body are one window tall, so a body background is sized to the
    window and, left to repeat and scroll, starts again partway down a long
    page (the Cyberpunk glow showed a seam). Pinned to the viewport, with the
    glow drawn once, it stays whole while the content scrolls."""
    for theme in ("cyberpunk", "matrix"):
        assert "background-attachment: fixed" in _body_rule(theme), theme
    glow = next(line for line in _body_rule("cyberpunk").splitlines() if "radial-gradient" in line)
    assert "no-repeat" in glow
