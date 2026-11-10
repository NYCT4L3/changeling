"""
GUI service layer -- everything the dashboard does, as plain functions that
return JSON-ready dicts. The HTTP server (server.py) is a thin wrapper, so all
of this is testable without a browser.

Mirrors the CLI one-to-one: analyze a pcap, run the synthetic demo, verify the
audit log. Adds a tamper SIMULATION that works on a COPY of the log, never the
real one. Core path rules still hold: this file never imports changeling.reference at
module level (the optional reference labels come through changeling.cli's lazy hook).
"""

import os
import re
import secrets
import shutil
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Optional

from changeling.config_manager.config_loader import load_scoring_config_from_file
from changeling import paths
from changeling.dataset.scenarios import build_scenarios
from changeling.detection.audit_log import verify_log
from changeling.evaluation.metrics import EvaluationReport, evaluate
from changeling.pipeline import PipelineOutput, run_pipeline
from changeling.reporting.explanation import unattributed_note

# None = "ask changeling.paths at the moment of use" (a checkout's own folders,
# the per-user folders when installed, or CHANGELING_HOME). Tests set paths here.
DEFAULT_RESULTS_DB: Optional[Path] = None
DEFAULT_CONFIG_PATH: Optional[Path] = None
# Labeled captures are a source-checkout workflow: relative to where the GUI was started.
DEFAULT_LABELS = Path("captures") / "labels.yaml"
SYNTHETIC_CAVEAT = "Synthetic labeled scenarios: this checks the rule logic, not real-world accuracy."
REAL_CAVEAT = ("All real captures come from one Linux laptop, and the attacks were built to hit these checks. "
               "This shows the checks work on real traffic; it is not a real-world detection rate.")
MAX_KEYLOG_BYTES = 16 * 1024 * 1024
KEYLOG_TOKEN_RE = re.compile(r"^[0-9a-f]{16}$")
KEYLOG_TTL_SECONDS = 600
FINGERPRINT_LOOKUP_LIMIT = 500
MAX_FINGERPRINT_VALUE = 128
AUDIT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\.jsonl$")
DEFAULT_AUDIT_LOG = "audit.jsonl"
LIVE_POLL_SECONDS = 1.0          # how often the live loop looks for a closed ring file
LIVE_LIMITS = {"window_s": (10, 300), "horizon_min": (1, 60), "max_min": (1, 480)}
LIVE_FILTER_MAX = 200
TAMPER_COPY = "audit_tampered_copy.jsonl"


class ReadOnlyLabel(Exception):
    """The run's label came from captures/labels.yaml (the single source of
    truth for imported captures); the GUI never edits it."""


class UnknownLog(LookupError):
    """No audit log of that name in the GUI workdir (the GUI answers 404)."""


def read_audit_records(path: Path, pending: Optional[list] = None) -> tuple[list[dict], list[int]]:
    """(records, bad line numbers). Each record gets its 1-based `line`; a
    line that is not a JSON object is reported, never raised. A LAST line
    without its newline that doesn't parse is a record still being appended
    by a running job: skipped (its number goes into `pending`), not bad."""
    import json

    records, bad = [], []
    if not path.exists():
        return records, bad
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                record = None
            if isinstance(record, dict):
                records.append({**record, "line": number})
            elif not line.endswith("\n"):
                if pending is not None:
                    pending.append(number)
            else:
                bad.append(number)
    return records, bad


def evaluation_to_dict(r: EvaluationReport) -> dict:
    return {
        "tp": r.tp, "fp": r.fp, "tn": r.tn, "fn": r.fn,
        "precision": r.precision, "recall": r.recall, "false_positive_rate": r.false_positive_rate,
        "f1": r.f1, "accuracy": r.accuracy, "abstention_rate": r.abstention_rate,
        "anomalous": f"{r.anomalous_alerted}/{r.anomalous_total}",
        "unknown": f"{r.unknown_abstained}/{r.unknown_total}",
        "disagreements": len(r.verdict_mismatches),
    }


def _session_rows(out: PipelineOutput, names=None, label_lookup=None) -> list[dict]:
    rows = []
    for result, explanation in zip(out.results, out.explanations):
        label = ""
        if names:
            label = names.get(result.flow_judgements[0].flow_id, "")
        rows.append({
            "label": label,
            "session_id": result.session_id,
            "verdict": result.verdict,
            "score": result.score.score,
            "flow_count": len(result.flow_judgements),
            "drift_count": len(result.drift_events),
            "failed_checks": list(result.score.failed_checks),
            "headline": explanation.headline,
            "narrative": explanation.narrative,
            "recommended_action": explanation.recommended_action,
            "explanation_source": explanation.source,
            "reasons": [
                {"source": r.source, "flow_id": r.flow_id, "observed": r.observed, "why": r.why}
                for r in explanation.reasons
            ],
            "reference_labels": label_lookup(result) if label_lookup else None,
        })
    return rows


def _run_dict(mode: str, out: PipelineOutput, rows, note=None, evaluation=None) -> dict:
    return {
        "stored": out.run_id is not None,
        "mode": mode,
        "counts": out.verdict_counts(),
        "sessions": rows,
        "note": note,
        "notes": list(out.notes),
        "summary": out.summary,
        "explanation_source": out.explanation_source,
        "run_id": out.run_id or "current",
        "evaluation": evaluation,
        "report_markdown": out.report_text,
    }


def _empty_audit_csv() -> str:
    from changeling.reporting.csv_export import AUDIT_CSV_COLUMNS

    return ",".join(AUDIT_CSV_COLUMNS) + "\n"


class Dashboard:
    """Holds the working folder (audit log, last report, a pending key log)
    for one GUI process."""

    def __init__(self, workdir: Path, results_db_path=None, labels_path=None, config_path=None, dumpcap=None,
                 live_root=None):
        # Read at call time, not import time, so tests can redirect the default.
        self.config_path = Path(config_path or DEFAULT_CONFIG_PATH or paths.ensure_user_config())
        self.labels_path = Path(labels_path) if labels_path else DEFAULT_LABELS
        self.real_evaluation_result = None   # last real-capture evaluation (memory only; never stored)
        self.workdir = Path(workdir)
        paths.ensure_dir(self.workdir)
        self.audit_path = self.workdir / "audit.jsonl"
        self.results_db_path = Path(results_db_path or DEFAULT_RESULTS_DB or paths.results_db())
        self.last_report = ""
        # The latest finished run as a RunView (display only). Demo runs are
        # never stored, so this is how /api/runs/current reaches them.
        self.current_view = None
        self.current_stored_id = None
        # A key log left over from a crashed or rejected upload is never kept
        # across restarts: it holds session secrets.
        self.discard_keylog()
        # Live capture: dumpcap's argv prefix (None = find it at call time; tests pass the fake),
        # the running capture, its stop signal and its latest status (display only).
        self.dumpcap = list(dumpcap) if dumpcap else None
        # Where live captures are kept: `changeling gui` passes the same
        # <data>/live the CLI uses; a dashboard given only a workdir (tests, an
        # explicit --workdir) keeps everything below that folder.
        self.live_root = Path(live_root) if live_root is not None else self.workdir / "live"
        self._live_params = None
        self._live_capture = None
        self._live_stop = None
        self._live_stats = None
        self._live_started = None

    # ---- options shared by demo and analyze ----
    def _options(self, use_llm: bool, redact: bool, store: bool, model=None) -> dict:
        from changeling.config_manager.config_loader import load_scoring_config_from_file

        options: dict = {"scoring": load_scoring_config_from_file(self.config_path)}
        if use_llm:
            from changeling.explanation import llm_explainer

            kwargs = {"redact_ips": redact}
            if model:
                kwargs["model"] = model
            options["explainer"] = llm_explainer.LLMExplainer(**kwargs)
        if store:
            from changeling.storage.results_db import ResultsDB

            try:
                options["results_db"] = ResultsDB(self.results_db_path)
            except (sqlite3.DatabaseError, RuntimeError) as exc:
                raise RuntimeError(f"results database unreadable ({exc}); untick 'Store in results DB' "
                                   "to analyze without storing") from exc
        return options

    def _run(self, options: dict, **kwargs) -> PipelineOutput:
        """Run the pipeline, then keep its RunView. The view is built while the
        results DB is still open, so "seen in earlier runs" can be looked up."""
        from changeling.reporting.run_view import build_live_run_view

        try:
            out = run_pipeline(**kwargs, **options)
            self.current_view = build_live_run_view(
                out, kwargs["bundles"], options["scoring"], source=kwargs.get("source"),
                keylog_used=kwargs.get("keylog_used", False), history_db=options.get("results_db"))
            self.current_stored_id = out.run_id
            return out
        finally:
            if "results_db" in options:
                options["results_db"].close()

    # ---- settings (spec 5.1): the next run uses them; stored runs are never re-scored ----
    def settings(self) -> dict:
        from changeling.config_manager.config_loader import load_configuration, settings_view

        return settings_view(load_configuration(self.config_path) if self.config_path.exists() else {})

    def save_settings(self, values: dict) -> dict:
        """ConfigError (a ValueError) names the bad field; the file is then untouched."""
        from changeling.config_manager.config_loader import ConfigError, update_configuration_file

        if self.config_path != paths.PACKAGED_CONFIG:
            return update_configuration_file(self.config_path, values)
        # We are reading the default shipped inside the package: a checkout
        # that never saved Settings, or an installed copy whose per-user
        # configuration could not be created at start. That file is never ours
        # to edit (it is tracked by git / lives in site-packages, and a pipx
        # environment is user-writable, so the write would silently succeed).
        # The save goes to the real location, seeded from the default; a
        # refused save leaves no file behind.
        import shutil

        target = paths.config_file()
        try:
            paths.ensure_dir(target.parent)
            shutil.copyfile(paths.PACKAGED_CONFIG, target)
        except (paths.PathsError, OSError):
            raise ConfigError(f"settings cannot be saved: the configuration file {target} could not be created. "
                              f"Set {paths.HOME_VARIABLE} to a writable folder and restart.") from None
        try:
            view = update_configuration_file(target, values)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        self.config_path = target
        return view

    # ---- demo ----
    def run_demo(self, use_llm: bool = False, redact: bool = False, model=None, progress=None) -> dict:
        scenarios = build_scenarios()
        bundles, names = [], {}
        for i, scenario in enumerate(scenarios, start=1):
            for b in scenario.bundles:
                bundles.append(replace(b, src_ip=f"10.0.{i}.1"))
                names[b.flow_id] = scenario.scenario_id
        options = self._options(use_llm, redact, store=False, model=model)   # synthetic data never enters the corpus
        lenient = evaluate(scenarios, scoring=options["scoring"])
        out = self._run(options, bundles=bundles, audit_path=self.audit_path, evaluation=lenient, source="demo",
                        progress=progress)
        self.last_report = out.report_text
        return _run_dict(
            "demo", out, _session_rows(out, names),
            note="Synthetic labeled scenarios: this checks the rule logic, not real-world accuracy.",
            evaluation={"lenient": evaluation_to_dict(lenient),
                        "strict": evaluation_to_dict(evaluate(scenarios, strict=True, scoring=options["scoring"]))},
        )

    # ---- key log ----
    # Each upload gets its own token (two browser tabs never share a key log).
    # The file holds session secrets: owner-only, used by ONE analysis, then
    # deleted; one never claimed is deleted after KEYLOG_TTL_SECONDS and at
    # every startup.
    def keylog_file(self, token: str) -> Path:
        if not KEYLOG_TOKEN_RE.match(token or ""):
            raise ValueError("invalid key log token")
        return self.workdir / f".pending_keylog_{token}"

    def _expire_keylogs(self) -> None:
        cutoff = time.time() - KEYLOG_TTL_SECONDS
        for path in self.workdir.glob(".pending_keylog*"):
            try:
                if path.stat().st_mtime < cutoff:
                    path.unlink(missing_ok=True)
            except OSError:
                pass

    def store_keylog(self, data: bytes) -> dict:
        """Hold an uploaded SSLKEYLOGFILE for the analysis that names its token."""
        if not data:
            return {"error": "empty key log"}
        if len(data) > MAX_KEYLOG_BYTES:
            return {"error": "key log too large"}
        from changeling.fingerprinting.tls_decrypt import parse_keylog

        entries = len(parse_keylog(data.decode("utf-8", errors="replace")))
        if not entries:
            return {"error": "no usable key log entries (expected NSS SSLKEYLOGFILE lines)"}
        self._expire_keylogs()
        token = secrets.token_hex(8)
        path = self.keylog_file(token)
        # Owner-only on POSIX. Windows ignores the mode bits; there the file is
        # protected by living in the per-user work folder. O_BINARY exists only
        # on Windows, where os.open would otherwise translate newlines.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return {"ok": True, "entries": entries, "token": token}

    def discard_keylog(self, token: Optional[str] = None) -> None:
        """Delete one pending key log, or (token None) every pending one."""
        if token is None:
            for path in self.workdir.glob(".pending_keylog*"):
                path.unlink(missing_ok=True)
        elif KEYLOG_TOKEN_RE.match(token):
            self.keylog_file(token).unlink(missing_ok=True)

    def _take_keylog(self, token: str):
        path = self.keylog_file(token)
        if not path.exists():
            raise ValueError("the uploaded key log has expired or was already used; upload it again")
        from changeling.fingerprinting.tls_decrypt import load_keylog

        try:
            return load_keylog(path)
        finally:
            path.unlink(missing_ok=True)

    # ---- analyze ----
    def run_analyze(self, pcap_path: Path, use_reference: bool = False, keylog_token: Optional[str] = None,
                    use_llm: bool = False, redact: bool = False, model=None, embedded: bool = True,
                    store: bool = True, progress=None, source_name=None, keylog=None) -> dict:
        """`source_name`: display-only name of the uploaded file (never a path);
        defaults to the pcap's own file name. `keylog_token`: the token
        store_keylog returned, or None for no uploaded key log. `keylog`: an
        already-loaded KeyLog (live capture's), merged under the uploaded and
        embedded ones (they win on conflicts)."""
        extra_keylog = keylog
        from changeling.capture.flow_manager import create_flows
        from changeling.capture.traffic_capture import load_pcap
        from changeling.fingerprinting.bundle import build_flow_fingerprints

        from changeling.fingerprinting import tls_decrypt

        # Open the results DB first: an unreadable one fails here, before the
        # slow load and before the pending key log is consumed.
        options = self._options(use_llm, redact, store=store, model=model)
        try:
            if progress is not None:
                progress("load")
            self._expire_keylogs()
            uploaded = self._take_keylog(keylog_token) if keylog_token else None
            embedded = tls_decrypt.embedded_keylog(pcap_path) if embedded else None
            keylog = uploaded.merge(embedded) if uploaded is not None else embedded
            if extra_keylog is not None:
                keylog = keylog.merge(extra_keylog) if keylog is not None else extra_keylog
            packets = load_pcap(str(pcap_path))
            flows = list(create_flows(packets).values())
            bundles = build_flow_fingerprints(flows, keylog)
        except BaseException:
            if "results_db" in options:
                options["results_db"].close()
            raise
        out = self._run(options, bundles=bundles, audit_path=self.audit_path,
                        source=source_name or Path(pcap_path).name,
                        keylog_used=keylog is not None, progress=progress)
        self.last_report = out.report_text

        lookup = None
        if use_reference:
            from changeling.cli import _label_lookup_factory
            lookup = _label_lookup_factory(str(paths.reference_table()), bundles)

        note = f"Loaded {len(packets)} packets, {len(flows)} flows."
        if embedded is not None:
            note += f" Using {len(embedded)} TLS secrets embedded in the capture file."
        if keylog is not None:
            note += (f" Decrypted {sum(1 for b in bundles if b.decrypted)} of "
                     f"{sum(1 for b in bundles if b.ja4 or b.ja4q)} TLS/QUIC flows"
                     + (" (the uploaded key log was then deleted)." if uploaded is not None else "."))
        unattributed = unattributed_note(bundles)
        if unattributed:
            note += f" {unattributed}"
        return _run_dict("analyze", out, _session_rows(out, label_lookup=lookup), note=note)

    # ---- live capture (M5): dumpcap ring buffer, previews, one stored run at Stop ----
    def _dumpcap(self):
        from changeling.capture import live

        return self.dumpcap if self.dumpcap is not None else live.dumpcap_command()

    def live_interfaces(self) -> list[dict]:
        from changeling.capture import live

        command = self._dumpcap()
        return [] if command is None else [{"name": i.name, "description": i.description}
                                           for i in live.list_interfaces(command)]

    def live_readiness(self, iface: Optional[str] = None) -> dict:
        from dataclasses import asdict

        from changeling.capture import live

        return asdict(live.capture_readiness(iface or None, self._dumpcap()))

    def validate_live_request(self, body) -> dict:
        """The POST /api/live/start body, checked. ValueError names the field."""
        if not isinstance(body, dict):
            raise ValueError("body must be a JSON object")
        clean = {}
        for name, (low, high) in LIVE_LIMITS.items():
            value = body.get(name)
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise ValueError(f"{name} must be a whole number {low}-{high}")
            clean[name] = value
        capture_filter = body.get("filter", "tcp or udp")
        if not isinstance(capture_filter, str) or len(capture_filter) > LIVE_FILTER_MAX:
            raise ValueError(f"filter must be text of at most {LIVE_FILTER_MAX} characters")
        clean["capture_filter"] = capture_filter.strip() or "tcp or udp"
        keylog_path = body.get("keylog_path") or None
        if keylog_path is not None and not isinstance(keylog_path, str):
            raise ValueError("keylog_path must be text")
        if keylog_path is not None:
            # "~/sslkeys.log" means the user's home. A relative path would be
            # read against wherever the server happened to be started.
            keylog_path = os.path.expanduser(keylog_path.strip())
            if not os.path.isabs(keylog_path):
                raise ValueError("keylog_path must be a full path (it may start with ~)")
        clean["keylog_path"] = keylog_path
        store = body.get("store", True)
        if not isinstance(store, bool):
            raise ValueError("store must be true or false")
        clean["store"] = store
        iface = body.get("iface")
        if not isinstance(iface, str) or iface not in {i["name"] for i in self.live_interfaces()}:
            raise ValueError("iface must be one of the interfaces dumpcap lists")
        clean["iface"] = iface
        return clean

    def begin_live(self, iface: str, window_s: int, horizon_min: int, max_min: int,
                   capture_filter: str = "tcp or udp", keylog_path: Optional[str] = None, store: bool = True):
        """Start dumpcap NOW (a bad filter or vanished interface raises
        LiveCaptureError with dumpcap's message, before any job exists) and
        return the job's work(progress). Previews replace current_view
        (source "LIVE preview · <iface>", never stored); at Stop the merged
        capture.pcap goes through run_analyze, exactly like an upload."""
        import threading

        from changeling.capture import live

        command = self._dumpcap()
        if command is None:
            raise live.LiveCaptureError("Wireshark's dumpcap was not found")
        if store:
            # Fail NOW, like Analyze does, not after an hour of capturing: an
            # unreadable results DB raises RuntimeError naming the way out.
            self._options(False, False, store=True)["results_db"].close()
        out_dir = self._new_live_folder()
        stamp = out_dir.name
        capture = live.LiveCapture(command, iface, out_dir, window_s=window_s, max_minutes=max_min,
                                   capture_filter=capture_filter)
        capture.start()
        self._live_capture = capture
        self._live_params = {"iface": iface, "window_s": window_s, "horizon_min": horizon_min, "max_min": max_min,
                             "filter": capture_filter, "keylog_path": keylog_path or "", "store": store}
        self._live_stop = threading.Event()
        self._live_started = time.monotonic()
        self._live_stats = live.LiveStats(elapsed_s=0.0, packets=0, windows=0, last_pass_at=None,
                                          keylog_warning=None, out_dir=str(out_dir))
        stop_event = self._live_stop

        def cancel():
            """The job was never accepted (Busy): stop THIS capture, and forget it
            only if it is still the one on display."""
            stop_event.set()
            capture.stop()
            # Never accepted as a job, so nobody will ever analyze it: the
            # folder (ours, created a moment ago for this capture) goes too.
            shutil.rmtree(out_dir, ignore_errors=True)
            if self._live_capture is capture:
                self._live_capture = None
                self._live_stats = None

        def work(progress):
            from changeling.reporting.run_view import build_live_run_view

            scoring = load_scoring_config_from_file(self.config_path)
            try:
                if progress is not None:
                    progress("capture")

                def on_preview(out, bundles, stats):
                    self.current_view = build_live_run_view(out, bundles, scoring, source=f"LIVE preview · {iface}",
                                                            keylog_used=any(b.decrypted for b in bundles))
                    self.current_stored_id = None
                    self._live_stats = stats

                def on_status(stats):
                    self._live_stats = stats

                result = live.run_live_session(capture, horizon_s=horizon_min * 60, keylog_path=keylog_path,
                                               on_preview=on_preview, should_stop=stop_event.is_set,
                                               scoring=scoring, poll_s=LIVE_POLL_SECONDS, on_status=on_status)
                stop_event.set()
                self._live_stats = live.LiveStats(
                    elapsed_s=round(time.monotonic() - self._live_started, 1), packets=result.packets,
                    windows=result.windows, last_pass_at=self._live_stats.last_pass_at,
                    keylog_warning=result.keylog_warning, out_dir=str(out_dir), warnings=result.warnings)
                keylog, _ = live.read_keylog_safely(keylog_path)
                try:
                    final = self.run_analyze(result.merged_path, embedded=False, store=store, progress=progress,
                                             source_name=f"live {iface} {stamp}", keylog=keylog)
                except Exception as exc:
                    # The packets are safe on disk: say where, so the run can
                    # be repeated with Analyze instead of being captured again.
                    raise RuntimeError(f"{exc} The capture is kept: analyze {result.merged_path} to try again.") from exc
                extra = [f"Capture folder (kept): {out_dir}."]
                if result.error:
                    extra.append(f"dumpcap stopped on its own: {result.error}")
                if result.keylog_warning:
                    extra.append(f"Key log: {result.keylog_warning}.")
                extra += [f"{w}." for w in result.warnings]
                final["note"] = " ".join([final.get("note") or "", *extra]).strip()
                final["live"] = {"out_dir": str(out_dir), "error": result.error, "packets": result.packets,
                                 "windows": result.windows, "keylog_warning": result.keylog_warning,
                                 "warnings": result.warnings}
                return final
            finally:
                stop_event.set()
                capture.stop()
                if self._live_capture is capture:
                    self._live_capture = None

        work.cancel = cancel
        return work

    def _new_live_folder(self) -> Path:
        """<live_root>/<UTC stamp>[-N]: never shared by two captures started in the same second."""
        from datetime import datetime, timezone

        # 700 (ensure_dir, and mkdir below): raw packets of the user's own traffic.
        base = paths.ensure_dir(self.live_root)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        for n in range(1, 1000):
            candidate = base / (stamp if n == 1 else f"{stamp}-{n}")
            try:
                candidate.mkdir(mode=0o700)
                return candidate
            except FileExistsError:
                continue
        raise RuntimeError("could not create a live capture folder")

    def run_live(self, iface, window_s, horizon_min, max_min, capture_filter="tcp or udp", keylog_path=None,
                 store=True, progress=None) -> dict:
        """begin_live + run it here (the CLI-style synchronous form)."""
        return self.begin_live(iface, window_s, horizon_min, max_min, capture_filter, keylog_path, store)(progress)

    def stop_live(self) -> bool:
        """Ask the running live capture to stop (it then analyzes and stores). False if none runs."""
        if self._live_stop is None or self._live_stop.is_set():
            return False
        self._live_stop.set()
        return True

    def shutdown_live(self) -> None:
        """Server exit: stop dumpcap now, so it never outlives us (the folder is kept)."""
        if self._live_stop is not None:
            self._live_stop.set()
        capture = self._live_capture
        if capture is not None:
            capture.stop()

    def live_status(self) -> Optional[dict]:
        """The latest live status (asdict of LiveStats + running), or None before any live capture."""
        from dataclasses import asdict

        if self._live_stats is None:
            return None
        running = self._live_stop is not None and not self._live_stop.is_set()
        status = {**asdict(self._live_stats), "running": running, "params": self._live_params}
        if running and self._live_started is not None:
            status["elapsed_s"] = round(time.monotonic() - self._live_started, 1)
        return status

    # ---- runs (display only: nothing here changes a stored verdict) ----
    @contextmanager
    def _open_db(self):
        """The results DB opened READ-ONLY, or None when the file doesn't exist (never created
        by a read). sqlite3.DatabaseError / RuntimeError (newer schema)
        propagate to the caller."""
        if not self.results_db_path.exists():
            yield None
            return
        from changeling.storage.results_db import ResultsDB

        db = ResultsDB(self.results_db_path, read_only=True)   # GETs never create, migrate or write
        try:
            yield db
        finally:
            db.close()

    def list_runs(self) -> dict:
        current = None
        if self.current_view is not None:
            v = self.current_view
            current = {"run_id": self.current_stored_id or "current", "source": v.source,
                       "created_at": v.created_at, "stored": self.current_stored_id is not None}
        runs, corpus = [], "ok"
        try:
            with self._open_db() as db:
                if db is None:
                    corpus = "missing"
                else:
                    keys = ("run_id", "created_at", "source", "keylog_used", "flow_count", "session_count",
                            "verdict_counts", "summary_source")
                    runs = [{k: r.get(k) for k in keys} for r in reversed(db.runs())]
                    labels = db.labels()
                    for r in runs:
                        r["keylog_used"] = bool(r["keylog_used"])
                        label = labels.get(r["run_id"])
                        r["label"] = {k: label[k] for k in ("label", "category", "origin")} if label else None
        except (sqlite3.DatabaseError, RuntimeError) as exc:
            corpus = f"unreadable: {exc}"
        return {"current": current, "runs": runs, "corpus": corpus}

    def _view(self, run_id: str):
        """(RunView, stored). UnknownRun if unknown."""
        from changeling.reporting.run_view import UnknownRun, build_stored_run_view

        if run_id == "current":
            if self.current_view is None:
                raise UnknownRun(run_id)
            return self.current_view, self.current_stored_id is not None
        with self._open_db() as db:
            if db is None:
                raise UnknownRun(run_id)
            return build_stored_run_view(db, run_id), True

    def run_view(self, run_id: str) -> dict:
        """The RunView as JSON plus display helpers: the "why it matters" text
        per check and each flow's per-layer OS identities."""
        from changeling.reporting.csv_export import identities
        from changeling.reporting.explanation import WHY_IT_MATTERS

        view, stored = self._view(run_id)
        data = {**view.to_dict(), "stored": stored, "why_it_matters": dict(WHY_IT_MATTERS)}
        data["label"] = self._current_label(run_id, view)
        for row, flow in zip(data["flows"], view.flows):
            row["identities"] = identities(flow)
        return data

    def run_csv(self, run_id: str, kind: str, flow_ids=None) -> tuple[str, str]:
        """Flows CSV (spec-15 columns). `flow_ids`: only these flows (the Flows
        screen's filter), in run order."""
        from changeling.reporting.csv_export import flows_to_csv

        if kind != "flows":
            raise ValueError(f"unknown CSV kind {kind!r}; expected flows (audit CSV: /api/audit-logs/<name>/csv)")
        from changeling.reporting.run_view import session_labels

        view, _ = self._view(run_id)
        flows = view.flows
        if flow_ids is not None:
            wanted = set(flow_ids)
            flows = [f for f in flows if f.flow_id in wanted]
        label = self._current_label(run_id, view)
        labels = session_labels(label, [s.session_id for s in view.sessions]) if label else None
        return flows_to_csv(flows, labels), f"flows_{run_id[:8]}.csv"

    def _current_label(self, run_id: str, view):
        """The run's label as stored NOW (a label set after the run finished
        still shows on /api/runs/current). Display only."""
        stored_id = self.current_stored_id if run_id == "current" else run_id
        if run_id == "current" and stored_id is None:
            return None
        if run_id != "current":
            return view.label
        try:
            with self._open_db() as db:
                return db.label(stored_id) if db is not None else None
        except (sqlite3.DatabaseError, RuntimeError):
            return None

    # ---- labels (ground truth, spec 5.3): never a verdict input ----
    def set_label(self, run_id: str, payload) -> dict:
        """payload {"label": benign|spoofed|anomalous|unknown|null, "category"?, "note"?}.
        null removes the label. UnknownRun / ReadOnlyLabel / ValueError."""
        from changeling.reporting.run_view import UnknownRun
        from changeling.storage.results_db import ResultsDB

        if not isinstance(payload, dict) or "label" not in payload:
            raise ValueError('body must be {"label": ..., "category"?: str, "note"?: str}')
        category, note = payload.get("category"), payload.get("note")
        if any(v is not None and not isinstance(v, str) for v in (category, note)):
            raise ValueError("category and note must be strings")
        if not self.results_db_path.exists():   # a write never creates the corpus
            raise UnknownRun(run_id)
        with ResultsDB(self.results_db_path) as db:
            if db.run(run_id) is None:
                raise UnknownRun(run_id)
            existing = db.label(run_id)
            if existing and existing["origin"] != "gui":
                raise ReadOnlyLabel("imported label: edit captures/labels.yaml and import again")
            if payload["label"] is None:
                db.remove_label(run_id)
                return {"run_id": run_id, "label": None}
            if not isinstance(payload["label"], str):
                raise ValueError("label must be a string or null")
            return db.set_label(run_id, payload["label"], category=category, note=note)

    # ---- import labeled captures (spec 5.4): a background job that WRITES the DB ----
    def import_labeled(self, labels, progress=None) -> dict:
        """Analyze + store every labeled capture with its label (rules only, no
        LLM), auditing to this workdir's audit.jsonl. Re-importing refreshes
        labels without re-analyzing."""
        from changeling.dataset.import_labeled import import_labeled_captures
        from changeling.storage.results_db import ResultsDB

        scoring = load_scoring_config_from_file(self.config_path)
        try:
            db = ResultsDB(self.results_db_path)
        except (sqlite3.DatabaseError, RuntimeError) as exc:
            raise RuntimeError(f"results database unreadable ({exc}); cannot import") from exc
        with db:
            outcomes = import_labeled_captures(labels, db, scoring=scoring, audit_path=self.audit_path,
                                               progress=progress)
        return {"run_id": None,
                "imported": sum(o.status == "imported" for o in outcomes),
                "refreshed": sum(o.status == "refreshed" for o in outcomes),
                "errors": [{"name": o.name, "error": o.error} for o in outcomes if o.error],
                "captures": [{"name": o.name, "status": o.status, "run_id": o.run_id, "sessions": o.sessions,
                              "in_scope_sessions": o.in_scope_sessions} for o in outcomes]}

    # ---- dataset (spec 16): read-only on the DB ----
    def build_dataset_csv(self, options) -> tuple[str, str, dict]:
        """options {"seed"?: int, "test_fraction"?: number, "include_unlabeled"?: bool}.
        (csv text, file name, manifest). ValueError for bad options;
        UnknownRun-style "no corpus" is a FileNotFoundError."""
        from datetime import datetime, timezone

        from changeling.dataset.builder import build_dataset, dataset_to_csv

        if not isinstance(options, dict):
            raise ValueError("body must be a JSON object")
        seed = options.get("seed", 42)
        fraction = options.get("test_fraction", 0.2)
        unlabeled = options.get("include_unlabeled", False)
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise ValueError("seed must be an integer")
        if isinstance(fraction, bool) or not isinstance(fraction, (int, float)) or not 0 <= fraction <= 0.9:
            raise ValueError("test_fraction must be a number between 0 and 0.9")
        if not isinstance(unlabeled, bool):
            raise ValueError("include_unlabeled must be true or false")
        with self._open_db() as db:
            if db is None:
                raise FileNotFoundError("no corpus yet: analyze a capture or import labeled captures first")
            result = build_dataset(db, include_unlabeled=unlabeled, seed=seed, test_fraction=float(fraction))
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        manifest = {k: v for k, v in result.manifest.items() if k != "columns"}
        return dataset_to_csv(result), f"dataset_{stamp}.csv", manifest

    # ---- evaluation (display only; never writes the DB) ----
    def synthetic_evaluation(self) -> dict:
        from changeling.config_manager.config_loader import load_scoring_config_from_file

        scenarios = build_scenarios()
        scoring = load_scoring_config_from_file(self.config_path)
        return {"kind": "synthetic", "scenarios": len(scenarios),
                "lenient": evaluation_to_dict(evaluate(scenarios, scoring=scoring)),
                "strict": evaluation_to_dict(evaluate(scenarios, strict=True, scoring=scoring)),
                "caveat": SYNTHETIC_CAVEAT}

    def load_real_labels(self):
        """The labeled captures, or ValueError (LabelsError is one) for a
        missing or malformed labels file: checked before a job starts."""
        from changeling.evaluation.real_captures import load_labels

        if not self.labels_path.is_file():
            raise ValueError(f"labels file not found: {self.labels_path} (record captures with "
                             "scripts/capture_labeled.py)")
        return load_labels(self.labels_path)

    def run_real_evaluation(self, labels, progress=None) -> dict:
        """Analyze every labeled capture (each loaded once, scored under both
        policies), the same way `cli evaluate-captures` does."""
        from datetime import datetime, timezone

        from changeling.config_manager.config_loader import load_scoring_config_from_file
        from changeling.evaluation import real_captures

        loaded = {}

        def loader(label):
            if label.name not in loaded:
                if progress is not None:
                    progress(f"load {label.name}")
                loaded[label.name] = real_captures._load_capture(label)
            return loaded[label.name]

        scoring = load_scoring_config_from_file(self.config_path)
        lenient, outcomes = real_captures.evaluate_captures(labels, scoring=scoring, loader=loader)
        if progress is not None:
            progress("score")
        strict, _ = real_captures.evaluate_captures(labels, strict=True, scoring=scoring, loader=loader)
        self.real_evaluation_result = {
            "kind": "real", "finished_at": datetime.now(timezone.utc).isoformat(),
            "lenient": evaluation_to_dict(lenient), "strict": evaluation_to_dict(strict),
            "captures": [{"name": o.label.name, "category": o.label.category, "expect": o.label.expect,
                          "flows": o.flows, "decrypted_flows": o.decrypted_flows, "owned_flows": o.owned_flows,
                          "verdicts": [list(v) for v in o.verdicts],
                          "out_of_scope_sessions": o.out_of_scope_sessions, "error": o.error}
                         for o in outcomes],
            "caveat": REAL_CAVEAT}
        return {"run_id": None, "evaluation": "real"}

    def corpus_evaluation(self) -> dict:
        """Tally of the labeled runs stored in the results DB (read-only)."""
        from changeling.evaluation.corpus import evaluate_labeled_runs

        base = {"kind": "corpus", "caveat": REAL_CAVEAT, "runs": [], "lenient": None, "strict": None}
        try:
            with self._open_db() as db:
                if db is None:
                    return {**base, "status": "missing"}
                lenient, runs = evaluate_labeled_runs(db)
                if not runs:
                    return {**base, "status": "no_labels"}
                strict, _ = evaluate_labeled_runs(db, strict=True)
        except (sqlite3.DatabaseError, RuntimeError) as exc:
            return {**base, "status": f"unreadable: {exc}"}
        return {**base, "status": "ok", "runs": runs, "lenient": evaluation_to_dict(lenient),
                "strict": evaluation_to_dict(strict)}

    def real_evaluation(self) -> dict:
        return self.real_evaluation_result or {"status": "not_run"}

    # ---- corpus (History; display only) ----
    def corpus(self) -> dict:
        empty = {"verdict_totals": {}, "failed_check_totals": {}, "runs": []}
        try:
            with self._open_db() as db:
                if db is None:
                    return {"status": "missing", **empty}
                return {"status": "ok", "verdict_totals": db.verdict_totals(),
                        "failed_check_totals": db.failed_check_totals(), "runs": db.run_verdict_mix()}
        except (sqlite3.DatabaseError, RuntimeError) as exc:
            return {"status": f"unreadable: {exc}", **empty}

    def fingerprint_lookup(self, layer: str, value: str) -> dict:
        """Every stored flow that carried `value` on `layer` (capped)."""
        from changeling.storage.results_db import FINGERPRINT_COLUMNS

        if layer not in FINGERPRINT_COLUMNS:
            raise ValueError(f"unknown fingerprint layer {layer!r}; expected one of {', '.join(FINGERPRINT_COLUMNS)}")
        if not value or len(value) > MAX_FINGERPRINT_VALUE:
            raise ValueError(f"fingerprint value must be 1-{MAX_FINGERPRINT_VALUE} characters")
        with self._open_db() as db:
            if db is None:
                return {"rows": [], "truncated": False, "status": "missing"}
            rows = db.fingerprint_history(layer, value)
        return {"rows": rows[:FINGERPRINT_LOOKUP_LIMIT], "truncated": len(rows) > FINGERPRINT_LOOKUP_LIMIT,
                "status": "ok"}

    # ---- audit log ----
    # Only *.jsonl files directly in the workdir (regular files, no symlinks,
    # the tamper copy excluded) are offered; a requested name is resolved by
    # matching it against that listing, never by joining it onto a path.
    def audit_logs(self) -> list[dict]:
        from datetime import datetime, timezone

        logs = []
        for path in sorted(self.workdir.glob("*.jsonl")):
            if (path.name == TAMPER_COPY or not AUDIT_NAME_RE.match(path.name) or path.is_symlink()
                    or not path.is_file()):
                continue
            stat = path.stat()
            records, _ = read_audit_records(path)
            logs.append({"name": path.name, "records": len(records), "bytes": stat.st_size,
                         "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()})
        return logs

    def audit_log_path(self, name: Optional[str] = None) -> Path:
        """The log called `name` (default audit.jsonl, addressable even before
        it exists). UnknownLog otherwise."""
        name = name or DEFAULT_AUDIT_LOG
        if name == DEFAULT_AUDIT_LOG:
            return self.audit_path
        if not any(log["name"] == name for log in self.audit_logs()):
            raise UnknownLog(name)
        return self.workdir / name

    def audit_records(self, name: str) -> dict:
        pending: list[int] = []
        records, bad = read_audit_records(self.audit_log_path(name), pending)
        return {"records": records, "bad_lines": bad, "pending_lines": len(pending)}

    def audit_csv(self, name: str) -> tuple[str, str]:
        """ValueError("line N: ...") for a malformed log."""
        from changeling.reporting.csv_export import audit_log_to_csv

        path = self.audit_log_path(name)
        if not path.exists():
            return _empty_audit_csv(), path.stem + ".csv"
        return audit_log_to_csv(path, skip_partial_tail=True), path.stem + ".csv"

    def verify(self, name: Optional[str] = None) -> dict:
        path = self.audit_log_path(name)
        ok, bad_line = verify_log(path)
        return {"ok": ok, "bad_line": bad_line, "records": len(read_audit_records(path)[0]), "log": path.name}

    def tamper_demo(self, name: Optional[str] = None) -> dict:
        """Downgrade one verdict in a COPY of the log and verify the copy."""
        source = self.audit_log_path(name)
        if not read_audit_records(source)[0]:
            return {"error": "The audit log is empty. Run the demo or analyze a capture first."}
        copy = self.workdir / TAMPER_COPY
        shutil.copyfile(source, copy)
        lines = copy.read_text(encoding="utf-8").splitlines()
        target = next((i for i, line in enumerate(lines) if '"verdict": "FLAGGED"' in line), 0)
        original = lines[target]
        for old in ('"verdict": "FLAGGED"', '"verdict": "SUSPICIOUS"', '"verdict": "UNCERTAIN"'):
            if old in original:
                lines[target] = original.replace(old, '"verdict": "CONSISTENT"')
                break
        else:
            lines[target] = original.replace('"score": ', '"score": 9')
        copy.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, bad_line = verify_log(copy)
        return {
            "edited_line": target + 1, "before": original, "after": lines[target],
            "ok": ok, "bad_line": bad_line, "original_log_still_ok": verify_log(source)[0],
        }