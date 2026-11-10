"""
Local web dashboard server (standard library only).

  python -m changeling.gui.server [--port 8765] [--workdir out/gui] [--no-browser]

Safety, because this parses untrusted packet captures:
  - binds to 127.0.0.1 only, never the network;
  - rejects requests whose Host header isn't localhost (DNS-rebinding guard);
  - POSTs must carry X-Requested-With: dashboard (a cross-site page can't set it);
  - uploads are capped, written to a temp file with a server-chosen name
    (the client's filename is never used as a path), and deleted afterwards.
"""

import argparse
import atexit
import json
import re
import shutil
import signal
import sqlite3
import sys
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse

from changeling import paths
from changeling.gui.jobs import Busy, JobRunner
from changeling.gui.service import KEYLOG_TOKEN_RE, MAX_KEYLOG_BYTES, Dashboard, ReadOnlyLabel, UnknownLog
from changeling.reporting.run_view import UnknownRun

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".woff2": "font/woff2",
    ".svg": "image/svg+xml",
}
MAX_UPLOAD_BYTES = 256 * 1024 * 1024
MAX_JSON_BODY = 4 * 1024 * 1024
MAX_CONFIG_BODY = 64 * 1024
ALLOWED_HOSTS = ("localhost", "127.0.0.1")
# Ollama model names, namespaced ones included ("library/qwen2.5:14b"); no
# leading slash and no "..", so a name can never read as a path.
MODEL_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9._:-][A-Za-z0-9._:/-]{0,63}$")
JOB_RE = re.compile(r"^/api/jobs/([0-9a-f]{12})$")
AUDIT_RE = re.compile(r"^/api/audit-logs/([^/]+)/(records|csv)$")
LABEL_RE = re.compile(r"^/api/runs/([0-9a-f]{32})/label$")
RUN_RE = re.compile(r"^/api/runs/(current|[0-9a-f]{32})(/csv)?$")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
MAX_NAME = 128
class BadLength(ValueError):
    """A negative or non-numeric Content-Length (would block a server thread)."""
SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; "
                                "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    "X-Frame-Options": "DENY",
}


def resolve_static(url_path: str) -> Optional[Path]:
    """Map `/static/<rel>` to a file under STATIC_DIR, or None (-> 404).

    Decodes once, then refuses NUL, backslashes, empty names, absolute parts
    and any `..` segment; the resolved path (symlinks followed) must still be
    inside STATIC_DIR, be a regular file and have an allowlisted extension."""
    path = unquote(url_path)
    if not path.startswith("/static/") or "\x00" in path or "\\" in path:
        return None
    rel = path[len("/static/"):]
    parts = rel.split("/")
    if not rel or rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
        return None
    root = STATIC_DIR.resolve()
    candidate = (root / rel).resolve()
    if not candidate.is_relative_to(root) or not candidate.is_file() or candidate.suffix not in STATIC_TYPES:
        return None
    return candidate


def display_name(raw: Optional[str]) -> Optional[str]:
    """The uploaded file's name for display only (run `source`): basename,
    control characters removed, at most MAX_NAME characters. Never a path."""
    if not raw:
        return None
    name = CONTROL_CHARS.sub("", raw.replace("\\", "/").rsplit("/", 1)[-1]).strip()
    return name[:MAX_NAME] or None


def make_handler(dashboard: Dashboard, runner: JobRunner):
    # One live start at a time: the busy check, dumpcap's start and the job's
    # creation must not interleave with another start (two dumpcaps, one unstoppable).
    live_start_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = "FingerprintDashboard"

        def log_message(self, fmt, *args):  # keep the terminal quiet during a demo
            pass

        # ---- helpers ----
        def _send(self, status: int, body: bytes, content_type: str, extra=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict):
            self._send(status, json.dumps(payload).encode("utf-8"), "application/json")

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            return host in ALLOWED_HOSTS

        # ---- routes ----
        def do_GET(self):
            try:
                return self._get()
            except Exception as exc:  # JSON error instead of a dropped connection (spec 7)
                return self._json(500, {"error": f"{type(exc).__name__}: {exc}"})

        def _get(self):
            if not self._host_ok():
                return self._json(403, {"error": "bad host"})
            path = urlparse(self.path).path
            if path == "/":
                return self._send(200, (STATIC_DIR / "index.html").read_bytes(), STATIC_TYPES[".html"])
            if path.startswith("/static/"):
                file = resolve_static(path)
                if file is None:
                    return self._json(404, {"error": "not found"})
                return self._send(200, file.read_bytes(), STATIC_TYPES[file.suffix])
            if path.startswith("/api/") and self.headers.get("X-Requested-With") != "dashboard":
                return self._json(403, {"error": "missing X-Requested-With header"})
            if path.startswith("/api/jobs/"):
                match = JOB_RE.match(path)
                job = runner.status(match.group(1)) if match else None
                return self._json(200, job) if job is not None else self._json(404, {"error": "unknown job"})
            if path == "/api/runs":
                return self._json(200, {**dashboard.list_runs(), "running_job": runner.running()})
            if path.startswith("/api/runs/"):
                return self._runs(path, parse_qs(urlparse(self.path).query))
            if path == "/api/evaluation":
                kind = parse_qs(urlparse(self.path).query).get("kind", [""])[0]
                if kind == "synthetic":
                    return self._json(200, dashboard.synthetic_evaluation())
                if kind == "real":
                    return self._json(200, dashboard.real_evaluation())
                if kind == "corpus":
                    return self._json(200, dashboard.corpus_evaluation())
                return self._json(400, {"error": "kind must be real, corpus or synthetic"})
            if path == "/api/audit-logs":
                return self._json(200, {"logs": dashboard.audit_logs()})
            if path.startswith("/api/audit-logs/"):
                return self._audit(path)
            if path == "/api/live/interfaces":
                return self._json(200, {"interfaces": dashboard.live_interfaces()})
            if path == "/api/live/readiness":
                iface = parse_qs(urlparse(self.path).query).get("iface", [None])[0]
                return self._json(200, dashboard.live_readiness(iface))
            if path == "/api/live/status":
                return self._json(200, dashboard.live_status() or {"running": False})
            if path == "/api/config":
                return self._json(200, dashboard.settings())
            if path == "/api/corpus":
                return self._json(200, dashboard.corpus())
            if path == "/api/fingerprints":
                query = parse_qs(urlparse(self.path).query)
                try:
                    return self._json(200, dashboard.fingerprint_lookup(query.get("layer", [""])[0],
                                                                        query.get("value", [""])[0]))
                except ValueError as exc:
                    return self._json(400, {"error": str(exc)})
            if path == "/api/report":
                if not dashboard.last_report:
                    return self._json(404, {"error": "no report for this run yet (reports belong to the run made in this session)"})
                return self._send(200, dashboard.last_report.encode("utf-8"), "text/markdown; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="report.md"'})
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            if not self._host_ok():
                return self._json(403, {"error": "bad host"})
            if self.headers.get("X-Requested-With") != "dashboard":
                return self._json(403, {"error": "missing X-Requested-With header"})
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query)

            def flag(name: str, default: str = "0") -> bool:
                return query.get(name, [default])[0] == "1"

            try:
                if parsed.path == "/api/config":   # a running job keeps the config it started with
                    return self._config()
                if parsed.path == "/api/dataset":   # read-only on the DB: fine while a job runs
                    return self._dataset()
                label = LABEL_RE.match(parsed.path)
                if label:
                    return self._label(label.group(1))
                if parsed.path.startswith("/api/runs/"):   # filtered CSV: reads memory/DB only, fine while busy
                    return self._filtered_csv(parsed.path, query)
                if parsed.path == "/api/live/stop":       # works while busy: it IS the running job's control
                    if not dashboard.stop_live():
                        return self._json(409, {"error": "no live capture is running"})
                    return self._json(200, {"stopping": True})
                if parsed.path == "/api/live/start":
                    return self._live_start()
                if parsed.path not in ("/api/demo", "/api/analyze", "/api/keylog", "/api/verify", "/api/tamper-demo",
                                       "/api/evaluation/real", "/api/import-labeled"):
                    return self._json(404, {"error": "not found"})
                token = query.get("keylog", ["0"])[0]
                token = None if token == "0" else token
                if parsed.path == "/api/analyze" and token is not None and not KEYLOG_TOKEN_RE.match(token):
                    return self._json(400, {"error": "invalid key log token; upload the key log again"})
                self._token = token
                if runner.busy:   # checked BEFORE reading any upload body
                    return self._reject(parsed.path, 409, self._busy())
                model = query.get("model", [None])[0]
                if model is not None and not MODEL_RE.match(model):
                    return self._reject(parsed.path, 400, {"error": "invalid model name"})
                llm = dict(use_llm=flag("llm"), redact=flag("redact"), model=model)
                if parsed.path == "/api/demo":
                    return self._start("demo", lambda progress: dashboard.run_demo(**llm, progress=progress))
                if parsed.path == "/api/analyze":
                    return self._analyze(llm, flag, display_name(query.get("name", [None])[0]), token)
                if parsed.path == "/api/keylog":
                    return self._keylog()
                if parsed.path == "/api/import-labeled":
                    labels = dashboard.load_real_labels()     # bad/missing labels -> 400 before any job
                    return self._start("import", lambda progress: dashboard.import_labeled(labels, progress))
                if parsed.path == "/api/evaluation/real":
                    labels = dashboard.load_real_labels()     # bad/missing labels -> 400 before any job
                    return self._start("evaluation", lambda progress: dashboard.run_real_evaluation(labels, progress))
                try:   # never read the audit log while a job is starting to append to it
                    with runner.exclusive("verify" if parsed.path == "/api/verify" else "tamper demo"):
                        log = query.get("log", [None])[0]
                        result = dashboard.verify(log) if parsed.path == "/api/verify" else dashboard.tamper_demo(log)
                except Busy:
                    return self._json(409, self._busy())
                except UnknownLog:
                    return self._json(404, {"error": "unknown audit log"})
                return self._json(200, result)
            except BadLength as exc:
                return self._reject(parsed.path, 400, {"error": str(exc)})
            except Exception as exc:  # report to the UI instead of dropping the connection
                return self._json(400, {"error": f"{type(exc).__name__}: {exc}"})

        def _content_length(self) -> int:
            raw = self.headers.get("Content-Length")
            if raw is None or raw == "":
                return 0
            if not raw.strip().isdigit():
                raise BadLength("bad Content-Length")
            return int(raw)

        def _busy(self) -> dict:
            kind = runner.busy_kind or "analysis"
            return {"error": f"A {kind} job is already running. Wait for it to finish."}

        def _read_json(self, limit):
            """(body, None) or (None, error response already sent)."""
            length = self._content_length()
            if length > limit:
                return None, self._json(413, {"error": "request body too large"})
            try:
                return json.loads(self.rfile.read(length) or b"null"), None
            except ValueError:
                return None, self._json(400, {"error": "body must be JSON"})

        def _dataset(self):
            body, sent = self._read_json(MAX_CONFIG_BODY)
            if sent is not None:
                return sent
            try:
                text, name, manifest = dashboard.build_dataset_csv(body)
            except FileNotFoundError as exc:
                return self._json(404, {"error": str(exc)})
            except ValueError as exc:
                return self._json(400, {"error": str(exc)})
            except (sqlite3.DatabaseError, RuntimeError) as exc:
                return self._json(500, {"error": f"results database unreadable: {exc}"})
            return self._send(200, text.encode("utf-8"), "text/csv; charset=utf-8",
                              {"Content-Disposition": f'attachment; filename="{name}"',
                               "X-Dataset-Summary": json.dumps(manifest, separators=(",", ":"), default=str)})

        def _label(self, run_id):
            """POST /api/runs/<id>/label. Exclusive with jobs: no DB-lock fights
            with a run being stored."""
            body, sent = self._read_json(MAX_CONFIG_BODY)
            if sent is not None:
                return sent
            try:
                with runner.exclusive("label"):
                    return self._json(200, dashboard.set_label(run_id, body))
            except Busy:
                return self._json(409, self._busy())
            except UnknownRun:
                return self._json(404, {"error": "unknown run"})
            except ReadOnlyLabel as exc:
                return self._json(409, {"error": str(exc)})
            except ValueError as exc:
                return self._json(400, {"error": str(exc)})
            except (sqlite3.DatabaseError, RuntimeError) as exc:
                return self._json(500, {"error": f"results database unreadable: {exc}"})

        def _config(self):
            """POST /api/config, body {"values": {name: number | null}}."""
            from changeling.config_manager.config_loader import ConfigError

            body, sent = self._read_json(MAX_CONFIG_BODY)
            if sent is not None:
                return sent
            values = body.get("values") if isinstance(body, dict) else None
            if not isinstance(values, dict):
                return self._json(400, {"error": "body must be {\"values\": {name: number or null}}"})
            try:
                return self._json(200, dashboard.save_settings(values))
            except ConfigError as exc:
                return self._json(400, {"error": str(exc)})

        def _audit(self, path):
            match = AUDIT_RE.match(path)
            if not match:
                return self._json(404, {"error": "not found"})
            name, what = unquote(match.group(1)), match.group(2)
            try:
                if what == "records":
                    return self._json(200, dashboard.audit_records(name))
                text, filename = dashboard.audit_csv(name)
            except UnknownLog:
                return self._json(404, {"error": "unknown audit log"})
            except ValueError as exc:
                return self._json(400, {"error": f"audit log unreadable: {exc}"})
            return self._send(200, text.encode("utf-8"), "text/csv; charset=utf-8",
                              {"Content-Disposition": f'attachment; filename="{filename}"'})

        def _filtered_csv(self, path, query):
            """POST /api/runs/<id>/csv?kind=flows, body {"flow_ids": [str, ...]}."""
            match = RUN_RE.match(path)
            if not match or not match.group(2):
                return self._json(404, {"error": "not found"})
            length = self._content_length()
            if length > MAX_JSON_BODY:
                return self._json(413, {"error": "request body too large"})
            try:
                body = json.loads(self.rfile.read(length) or b"null")
            except ValueError:
                return self._json(400, {"error": "body must be JSON {\"flow_ids\": [...]}"})
            ids = body.get("flow_ids") if isinstance(body, dict) else None
            if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                return self._json(400, {"error": "flow_ids must be a list of strings"})
            return self._runs(path, query, flow_ids=ids)

        def _runs(self, path, query, flow_ids=None):
            match = RUN_RE.match(path)
            if not match:
                return self._json(404, {"error": "unknown run"})
            run_id, csv = match.groups()
            try:
                if csv:
                    text, name = dashboard.run_csv(run_id, query.get("kind", [""])[0], flow_ids=flow_ids)
                    return self._send(200, text.encode("utf-8"), "text/csv; charset=utf-8",
                                      {"Content-Disposition": f'attachment; filename="{name}"'})
                return self._json(200, dashboard.run_view(run_id))
            except UnknownRun:
                return self._json(404, {"error": "unknown run"})
            except ValueError as exc:
                return self._json(400, {"error": str(exc)})
            except (sqlite3.DatabaseError, RuntimeError) as exc:
                return self._json(500, {"error": f"results database unreadable: {exc}"})

        def _reject(self, route, status, payload):
            """Any analyze that never starts drops a pending key log: it was
            uploaded for that analysis only and holds session secrets."""
            if route == "/api/analyze" and getattr(self, "_token", None):
                dashboard.discard_keylog(self._token)
            return self._json(status, payload)

        def _start(self, kind, work, cleanup=None):
            try:
                job_id = runner.start(kind, work, cleanup=cleanup)
            except Busy:
                if cleanup is not None:
                    cleanup()
                return self._reject("/api/" + kind, 409, self._busy())
            return self._json(202, {"job_id": job_id})

        def _live_start(self):
            """POST /api/live/start: validate, start dumpcap synchronously (its
            own error → 400), then run the capture as a "live" job."""
            from changeling.capture.live import LiveCaptureError

            body, sent = self._read_json(MAX_CONFIG_BODY)
            if sent is not None:
                return sent
            if not live_start_lock.acquire(blocking=False):
                return self._json(409, {"error": "A live capture is already starting. Wait for it."})
            try:
                if runner.busy:
                    return self._json(409, self._busy())
                try:
                    params = dashboard.validate_live_request(body)
                except ValueError as exc:
                    return self._json(400, {"error": str(exc)})
                try:
                    work = dashboard.begin_live(**params)
                except LiveCaptureError as exc:
                    return self._json(400, {"error": f"dumpcap could not start: {exc}"})
                except RuntimeError as exc:      # an unreadable results DB, found before dumpcap starts
                    return self._json(400, {"error": str(exc)})
                try:
                    job_id = runner.start("live", work)
                except Busy:      # a non-live job slipped in: never leave this dumpcap running
                    work.cancel()
                    return self._json(409, self._busy())
                return self._json(202, {"job_id": job_id})
            finally:
                live_start_lock.release()

        def _keylog(self):
            length = self._content_length()
            if length <= 0:
                return self._json(400, {"error": "no key log received"})
            if length > MAX_KEYLOG_BYTES:
                return self._json(413, {"error": "key log too large"})
            result = dashboard.store_keylog(self.rfile.read(length))
            return self._json(400 if "error" in result else 200, result)

        def _analyze(self, llm: dict, flag, name=None, token=None):
            length = self._content_length()
            if length <= 0:
                return self._reject("/api/analyze", 400, {"error": "no capture file received"})
            if length > MAX_UPLOAD_BYTES:
                return self._reject("/api/analyze", 413, {"error": "capture file too large"})
            tmp = Path(tempfile.mkdtemp(prefix="fpd_"))
            cleanup = lambda: shutil.rmtree(tmp, ignore_errors=True)  # noqa: E731
            try:
                pcap = tmp / "upload.pcap"
                remaining = length
                with pcap.open("wb") as handle:
                    while remaining > 0:
                        chunk = self.rfile.read(min(1 << 20, remaining))
                        if not chunk:
                            break
                        handle.write(chunk)
                        remaining -= len(chunk)
            except Exception:
                cleanup()
                raise
            if remaining > 0:   # client went away mid-upload: never analyze (or store) a partial capture
                cleanup()
                return self._reject("/api/analyze", 400, {"error": "upload incomplete"})
            options = dict(use_reference=flag("reference"), keylog_token=token,
                           embedded=flag("embedded", "1"), store=flag("store", "1"),
                           source_name=name or "upload.pcap", **llm)
            return self._start("analyze", lambda progress: dashboard.run_analyze(pcap, **options, progress=progress),
                               cleanup=cleanup)

    return Handler


def create_server(workdir: Path, port: int = 8765, results_db_path=None, labels_path=None,
                  dumpcap=None, live_root=None) -> ThreadingHTTPServer:
    dashboard = Dashboard(workdir, results_db_path=results_db_path, labels_path=labels_path, dumpcap=dumpcap,
                          live_root=live_root)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(dashboard, JobRunner()))
    server.dashboard = dashboard      # main() stops a live capture on exit through it
    return server


def install_shutdown_handler(shutdown, signal_module=signal) -> bool:
    """Run `shutdown` (stop a live capture) when the process is asked to
    terminate, then exit. Returns whether the handler could be installed.

    SIGTERM is what `kill`, systemd and a closing terminal send on POSIX. On
    Windows the constant exists but the signal is only ever raised by the
    process itself, and `signal.signal` refuses when not called from the main
    thread; in every such case the `atexit` hook and Ctrl+C still stop the
    capture, so failing to install this handler is not an error."""
    try:
        signal_module.signal(signal_module.SIGTERM, lambda *_: (shutdown(), sys.exit(0)))
    except (ValueError, AttributeError, OSError):
        return False
    return True


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="changeling gui")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--workdir", default=None,
                        help="folder for uploads, audit logs and reports (default: see `changeling setup`)")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    try:
        # Default folders: live captures share <data>/live with `changeling
        # live-capture`. An explicit --workdir keeps everything inside it.
        if args.workdir:
            server = create_server(Path(args.workdir), args.port)
        else:
            server = create_server(paths.gui_workdir(), args.port, live_root=paths.live_dir())
    except paths.PathsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    # dumpcap is our child: never leave it capturing after the server goes away.
    atexit.register(server.dashboard.shutdown_live)
    install_shutdown_handler(server.dashboard.shutdown_live)
    url = f"http://localhost:{server.server_address[1]}/"
    print(f"Dashboard running at {url}  (Ctrl+C to stop)")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())