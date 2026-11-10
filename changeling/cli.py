"""
Week 11 -- command-line front end.

  python -m changeling.cli analyze capture.pcap [--keylog sslkeys.log] [--audit A.jsonl] [--report R.md]
                                         [--llm [--llm-redact] [--llm-model M]] [--db data/results.db | --no-db]
                                         [--config changeling/config/config.yaml] [--reference changeling/reference/reference_table.json]
  python -m changeling.cli demo [--audit A.jsonl] [--report R.md] [--llm] [--db D.sqlite]
                                                                 (synthetic labeled scenarios; no capture needed)
  python -m changeling.cli evaluate-captures [captures/labels.yaml] [--strict] [--config C.yaml]
                                                                 (score labeled REAL captures; see scripts/capture_labeled.py)
  python -m changeling.cli verify-log A.jsonl                           (exit 1 if the chain is broken, 2 if the file is missing)
  python -m changeling.cli db-summary [--db data/results.db]           (what the results database holds)

--keylog   decrypt your own captures with an SSLKEYLOGFILE so the HTTP-layer checks apply
--llm      a local Ollama model (default qwen2.5:14b; --llm-model qwen2.5:7b-instruct-q4_K_M is faster) writes
           the explanations/summary. Nothing leaves the machine unless OLLAMA_HOST points elsewhere;
           --llm-redact replaces IP addresses first. Verdicts never depend on it.
--db       analyze stores every run in data/results.db by default (--no-db to skip); demo only
           stores when --db is given, so synthetic scenarios don't pollute the real corpus.

`demo` is also the safe fallback if a live capture misbehaves during the presentation.

The reference table is only touched when --reference is given, and only AFTER
verdicts are final, to print labels next to them. Capture modules are imported
inside analyze so the rest of the CLI works without them.
"""

import argparse
import sqlite3
import sys
from dataclasses import replace
from pathlib import Path
from typing import Optional

from changeling import paths
from changeling.dataset.scenarios import build_scenarios
from changeling.detection.audit_log import verify_log
from changeling.detection.session_grouping import group_into_sessions
from changeling.evaluation.metrics import evaluate
from changeling.pipeline import run_pipeline
from changeling.reporting.explanation import unattributed_note


# None = "ask changeling.paths at the moment of use" (a checkout's data/, the
# per-user folder when installed, or CHANGELING_HOME). Tests set a path here.
DEFAULT_DB: Optional[Path] = None


def _default_db() -> Path:
    return Path(DEFAULT_DB) if DEFAULT_DB is not None else paths.results_db()


def _print_results(out, label_lookup=None, flow_names=None) -> None:
    counts = out.verdict_counts()
    print(f"Sessions analysed: {len(out.results)}  " + "  ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    explanations = {e.session_id: e for e in out.explanations}
    for result in out.results:
        name = ""
        if flow_names:
            name = f"[{flow_names.get(result.flow_judgements[0].flow_id, '?')}] "
        print("  " + name + result.summary())
        explanation = explanations.get(result.session_id)
        if explanation is not None and explanation.narrative:
            print(f"      {explanation.narrative}")
        if label_lookup is not None:
            print(f"      reference labels: {label_lookup(result)}")
    if out.summary:
        print("\nSummary (local LLM): " + out.summary)
    for note in out.notes:
        print(f"Note: {note}")
    if out.run_id:
        print(f"Stored as run {out.run_id}.")


def _label_lookup_factory(reference_path: str, bundles):
    from changeling.detection.reference_enrichment import enrich_session_result  # only place the CLI touches the reference side
    from changeling.reference.reference_db import ReferenceTable

    table = ReferenceTable.load(Path(reference_path))
    by_id = {s.session_id: s for s in group_into_sessions(list(bundles))}
    return lambda result: enrich_session_result(result, by_id[result.session_id].flows, table).label_summary()


def _pipeline_options(args, default_db: Optional[Path]) -> dict:
    """Shared --config / --llm / --db handling for analyze and demo."""
    from changeling.config_manager.config_loader import load_scoring_config_from_file

    options: dict = {"scoring": load_scoring_config_from_file(args.config)}
    if args.llm:
        from changeling.explanation.llm_explainer import DEFAULT_MODEL, LLMExplainer

        args.llm_model = getattr(args, "llm_model", None) or DEFAULT_MODEL
        options["explainer"] = LLMExplainer(model=args.llm_model, redact_ips=args.llm_redact)
    db_path = None if getattr(args, "no_db", False) else (Path(args.db) if args.db else default_db)
    if db_path is not None:
        from changeling.storage.results_db import ResultsDB

        paths.ensure_dir(Path(db_path).parent, explicit=bool(args.db))
        try:
            options["results_db"] = ResultsDB(db_path)
        except sqlite3.OperationalError as exc:
            # e.g. a read-only folder: one line naming the file, not a traceback
            raise paths.PathsError(f"cannot open the results database {db_path}: {exc}. "
                                   "Check the folder's permissions, or use --db / --no-db.") from exc
    return options


def _close(options: dict) -> None:
    if "results_db" in options:
        options["results_db"].close()


def _cmd_analyze(args) -> int:
    if not Path(args.pcap).is_file():
        print(f"error: capture file not found: {args.pcap}", file=sys.stderr)
        return 2
    if args.keylog and not Path(args.keylog).is_file():
        print(f"error: key log not found: {args.keylog}", file=sys.stderr)
        return 2
    return _analyze_path(args, args.pcap)


def _analyze_path(args, pcap_path: str, extra_keylog=None) -> int:
    """The analyze path after argument checks: load, fingerprint, run the
    pipeline (store/audit/report per args), print. live-capture runs its merged
    capture.pcap through here, so a live run is stored exactly as analyze
    would store that file. extra_keylog (a KeyLog) is merged under the
    --keylog file and embedded secrets (they win on conflicts)."""
    from changeling.capture.flow_manager import create_flows
    from changeling.capture.traffic_capture import load_pcap
    from changeling.fingerprinting.bundle import build_flow_fingerprints
    from changeling.fingerprinting.tls_decrypt import resolve_keylog

    keylog, embedded_count = resolve_keylog(pcap_path, args.keylog, use_embedded=not args.no_embedded_keys)
    if extra_keylog is not None:
        keylog = keylog.merge(extra_keylog) if keylog is not None else extra_keylog
    packets = load_pcap(pcap_path)
    flows = list(create_flows(packets).values())
    bundles = build_flow_fingerprints(flows, keylog)
    options = _pipeline_options(args, _default_db())
    try:
        out = run_pipeline(bundles, audit_path=args.audit, report_path=args.report, source=str(pcap_path),
                           keylog_used=keylog is not None, **options)
    finally:
        _close(options)
    print(f"Loaded {len(packets)} packets, {len(flows)} flows.")
    if embedded_count:
        print(f"Using {embedded_count} TLS secrets embedded in the capture file (pcapng Decryption Secrets Block).")
    if keylog is not None:
        print(f"Decrypted {sum(1 for b in bundles if b.decrypted)} of "
              f"{sum(1 for b in bundles if b.ja4 or b.ja4q)} TLS/QUIC flows with the key log.")
    lookup = _label_lookup_factory(args.reference, bundles) if args.reference else None
    _print_results(out, lookup)
    note = unattributed_note(bundles)
    if note:
        print(f"Note: {note}")
    return 0


def _cmd_check_capture(args) -> int:
    """Can dumpcap capture here? Prints the fix for this OS. 0 ready, 1 not, 2 no dumpcap."""
    from changeling.capture import live

    ready = live.capture_readiness(args.iface, live.dumpcap_command())
    if ready.ok:
        print(f"Live capture: ready ({ready.detail})")
        return 0
    print(f"Live capture: not ready -- {ready.problem}: {ready.detail}")
    if ready.fix_lines:
        print(f"To fix it on {ready.platform or 'this system'}:")
        for line in ready.fix_lines:
            print(f"  {line}")
    return 2 if ready.problem == "dumpcap_missing" else 1


def _cmd_setup(args) -> int:
    """What works on this machine and how to fix the rest. Read-only; exit 0."""
    from changeling import setup_check

    print(setup_check.render(setup_check.collect()))
    print("\nAnalysing capture files works. Lines marked [!!] need the steps shown; [--] are optional extras.")
    return 0


def _cmd_gui(args) -> int:
    """Start the local dashboard (same as `python -m changeling.gui.server`)."""
    from changeling.gui import server

    argv = []
    if args.port is not None:
        argv += ["--port", str(args.port)]
    if args.workdir:
        argv += ["--workdir", args.workdir]
    if args.no_browser:
        argv.append("--no-browser")
    return server.main(argv)


LIVE_LIMITS = {"window": (10, 300), "horizon": (1, 60), "max_minutes": (1, 480)}


def _cmd_live_capture(args) -> int:
    """Capture with dumpcap in rolling windows, print a preview line per window,
    then analyze (and store, like analyze) the whole capture once at the end."""
    import signal
    from datetime import datetime, timezone

    from changeling.capture import live

    for name, (low, high) in LIVE_LIMITS.items():
        if not low <= getattr(args, name) <= high:
            print(f"error: --{name.replace('_', '-')} must be {low}-{high}", file=sys.stderr)
            return 2
    if len(args.filter) > 200:
        print("error: --filter must be at most 200 characters", file=sys.stderr)
        return 2
    command = live.dumpcap_command()
    if command is None:
        print("error: Wireshark's dumpcap was not found; run `changeling check-capture`", file=sys.stderr)
        return 2
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.out_dir) if args.out_dir else paths.live_dir() / stamp
    paths.ensure_dir(out_dir, explicit=bool(args.out_dir))
    if live.ring_files(out_dir) or (out_dir / "capture.pcap").exists():
        # Every ring file in the folder is merged at the end: an earlier
        # capture's files would silently become part of this run.
        print(f"error: {out_dir} already holds a capture; choose an empty folder for --out-dir", file=sys.stderr)
        return 2
    capture = live.LiveCapture(command, args.iface, out_dir, window_s=args.window, max_minutes=args.max_minutes,
                               capture_filter=args.filter)
    try:
        capture.start()
    except live.LiveCaptureError as exc:
        print(f"error: dumpcap could not start: {exc}", file=sys.stderr)
        return 1
    print(f"Capturing on {args.iface} into {out_dir} (window {args.window} s, horizon {args.horizon} min, "
          f"max {args.max_minutes} min). Ctrl-C stops and analyzes everything.")

    stop = []

    def on_preview(out, bundles, stats):
        counts = out.verdict_counts()
        verdicts = ", ".join(f"{k} {counts[k]}" for k in sorted(counts)) or "none judged yet"
        warn = f" (key log: {stats.keylog_warning})" if stats.keylog_warning else ""
        print(f"[{int(stats.elapsed_s)}s] {stats.packets} packets, {len(bundles)} flows, sessions: {verdicts}{warn}",
              flush=True)

    previous = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))      # Ctrl-C = Stop, then the final analysis
    try:
        result = live.run_live_session(capture, horizon_s=args.horizon * 60, keylog_path=args.keylog,
                                       on_preview=on_preview, should_stop=lambda: bool(stop))
    finally:
        signal.signal(signal.SIGINT, previous)
        capture.stop()
    if result.error:
        print(f"warning: dumpcap stopped on its own: {result.error}", file=sys.stderr)
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    print(f"Capture stopped: {result.windows} window file(s), {result.packets} packets -> {result.merged_path}")
    keylog, warning = live.read_keylog_safely(args.keylog)
    if warning:
        print(f"warning: key log: {warning}", file=sys.stderr)
    args.keylog, args.no_embedded_keys, args.reference = None, True, None
    return _analyze_path(args, str(result.merged_path), extra_keylog=keylog)


def _cmd_demo(args) -> int:
    scenarios = build_scenarios()
    # one distinct client IP per scenario, so scenarios don't merge into one session
    bundles, flow_names = [], {}
    for i, scenario in enumerate(scenarios, start=1):
        for b in scenario.bundles:
            bundles.append(replace(b, src_ip=f"10.0.{i}.1"))
            flow_names[b.flow_id] = scenario.scenario_id
    options = _pipeline_options(args, None)
    report = evaluate(scenarios, scoring=options["scoring"])
    try:
        out = run_pipeline(bundles, audit_path=args.audit, report_path=args.report, evaluation=report,
                           source="demo", **options)
    finally:
        _close(options)
    print("Demo: synthetic labeled scenarios (rule logic check, not real-world accuracy)")
    _print_results(out, flow_names=flow_names)
    print(report.summary())
    return 0


def _cmd_evaluate_captures(args) -> int:
    from changeling.config_manager.config_loader import load_scoring_config_from_file
    from changeling.evaluation.real_captures import LabelsError, evaluate_captures, load_labels

    if not Path(args.labels).is_file():
        print(f"error: labels file not found: {args.labels} (record captures with scripts/capture_labeled.py)",
              file=sys.stderr)
        return 2
    try:
        labels = load_labels(args.labels)
    except LabelsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report, outcomes = evaluate_captures(labels, strict=args.strict, scoring=load_scoring_config_from_file(args.config))
    print(f"Real-capture evaluation: {len(labels)} labeled capture(s), policy={'strict' if args.strict else 'lenient'}")
    for o in outcomes:
        head = f"  [{o.label.category}] {o.label.name}"
        if o.error:
            print(f"{head}: SKIPPED -- {o.error}")
            continue
        verdicts = ", ".join(v for _, v in o.verdicts) or "no session in scope"
        expect = f" (expected {o.label.expect})" if o.label.expect else ""
        owned = f", {o.owned_flows} owned by the key log" if o.label.scope == "keylog" else ""
        print(f"{head}: {verdicts}{expect} | {o.flows} flows, {o.decrypted_flows} decrypted{owned}, "
              f"{o.out_of_scope_sessions} out-of-scope session(s) [scope: {o.label.scope}]")
    print(report.summary())
    for name, expected, actual in report.verdict_mismatches:
        print(f"  disagreement: {name} expected {expected}, got {actual}")
    return 1 if any(o.error for o in outcomes) else 0


def _cmd_import_labeled(args) -> int:
    """Analyze every labeled capture and store it in the results DB with its label."""
    import sqlite3

    from changeling.config_manager.config_loader import load_scoring_config_from_file
    from changeling.dataset.import_labeled import import_labeled_captures
    from changeling.evaluation.real_captures import LabelsError, load_labels
    from changeling.storage.results_db import ResultsDB

    if not Path(args.labels).is_file():
        print(f"error: labels file not found: {args.labels} (record captures with scripts/capture_labeled.py)",
              file=sys.stderr)
        return 2
    try:
        labels = load_labels(args.labels)
    except LabelsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    path = Path(args.db) if args.db else _default_db()
    paths.ensure_dir(path.parent, explicit=bool(args.db))
    try:
        db = ResultsDB(path)
    except (sqlite3.DatabaseError, RuntimeError) as exc:
        print(f"error: results database unreadable: {exc}", file=sys.stderr)
        return 2
    with db:
        outcomes = import_labeled_captures(labels, db, scoring=load_scoring_config_from_file(args.config),
                                           audit_path=Path(args.audit) if args.audit else None)
    print(f"Imported labeled captures into {path}:")
    for o in outcomes:
        if o.error:
            print(f"  {o.name}: ERROR -- {o.error}")
        else:
            print(f"  {o.name}: {o.status} (run {o.run_id[:8]}, {o.sessions} session(s), {o.in_scope_sessions} in scope)")
    return 1 if any(o.error for o in outcomes) else 0


def _cmd_build_dataset(args) -> int:
    """Dataset (CSV / JSONL + manifest) from the stored runs; read-only on the DB."""
    import sqlite3

    from changeling.dataset.builder import build_dataset, write_dataset
    from changeling.storage.results_db import ResultsDB

    if not 0 <= args.test_fraction <= 0.9:
        print("error: --test-fraction must be between 0 and 0.9", file=sys.stderr)
        return 2
    path = Path(args.db) if args.db else _default_db()
    if not path.is_file():
        print(f"error: results database not found: {path} (analyze or import-labeled first)", file=sys.stderr)
        return 2
    try:
        with ResultsDB(path, read_only=True) as db:
            result = build_dataset(db, include_unlabeled=args.include_unlabeled, seed=args.seed,
                                   test_fraction=args.test_fraction)
    except (sqlite3.DatabaseError, RuntimeError) as exc:
        print(f"error: results database unreadable: {exc}", file=sys.stderr)
        return 2
    formats = ("csv", "jsonl") if args.format == "both" else (args.format,)
    written = write_dataset(result, args.output, formats=formats)
    m = result.manifest
    print(f"{m['rows']} rows from {m['runs']} run(s) ({m['labeled_runs']} labeled); dropped: "
          f"{m['dropped_invalid']} invalid, {m['dropped_no_fingerprint']} without a fingerprint, "
          f"{m['dropped_duplicates']} duplicates, {m['dropped_out_of_scope']} outside their label's scope")
    for label, s in m["split"].items():
        print(f"  {label or '(unlabeled)'}: train {s['train_rows']} rows / {s['train_groups']} sessions, "
              f"test {s['test_rows']} rows / {s['test_groups']} sessions")
    for p in written:
        print(f"  wrote {p}")
    return 0


def _cmd_db_summary(args) -> int:
    from changeling.storage.results_db import ResultsDB

    path = Path(args.db) if args.db else _default_db()
    if not path.is_file():
        print(f"error: results database not found: {path}", file=sys.stderr)
        return 2
    with ResultsDB(path) as db:
        runs = db.runs()
        print(f"{path}: {len(runs)} runs")
        for run in runs[-10:]:
            print(f"  {run['created_at']}  {run['source']}  flows={run['flow_count']} "
                  f"sessions={run['session_count']} {run['verdict_counts']}")
        print("Verdict totals: " + (", ".join(f"{k}={v}" for k, v in sorted(db.verdict_totals().items())) or "none"))
        failed = db.failed_check_totals()
        if failed:
            print("Most failed checks: " + ", ".join(f"{k}={v}" for k, v in list(failed.items())[:5]))
    return 0


def _cmd_verify(args) -> int:
    if not Path(args.log).is_file():
        # verify_log() treats a missing file as an empty (valid) chain; on the
        # command line that would make a mistyped path look like a pass.
        print(f"error: audit log not found: {args.log}", file=sys.stderr)
        return 2
    ok, bad_line = verify_log(Path(args.log))
    print("Audit log OK: hash chain intact." if ok else f"AUDIT LOG TAMPERED: chain breaks at line {bad_line}.")
    return 0 if ok else 1


def _emit(text: str, out: Optional[str]) -> None:
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _cmd_export_csv(args) -> int:
    from changeling.reporting.csv_export import audit_log_to_csv, flows_to_csv

    if args.kind == "audit":
        if not args.source or not Path(args.source).is_file():
            print(f"error: audit log not found: {args.source}", file=sys.stderr)
            return 2
        try:
            text = audit_log_to_csv(Path(args.source))
        except ValueError as exc:
            print(f"error: {args.source}: {exc}", file=sys.stderr)
            return 2
        _emit(text, args.output)
        return 0

    from changeling.reporting.run_view import build_stored_run_view
    from changeling.storage.results_db import ResultsDB

    path = Path(args.db) if args.db else _default_db()
    if not path.is_file():   # ResultsDB() would create an empty one
        print(f"error: results database not found: {path}", file=sys.stderr)
        return 2
    try:
        db = ResultsDB(path, read_only=True)   # an export never migrates or writes the corpus
    except (sqlite3.DatabaseError, RuntimeError) as exc:
        print(f"error: results database unreadable: {exc}", file=sys.stderr)
        return 2
    with db:
        run_id = db.latest_run_id() if args.run == "latest" else args.run
        if run_id is None or db.run(run_id) is None:
            print(f"error: no run {args.run!r} in {path}", file=sys.stderr)
            return 2
        _emit(flows_to_csv(build_stored_run_view(db, run_id).flows), args.output)
    return 0


CONFIG_HELP = "scoring thresholds/weights YAML (default: your configuration file, see `setup`)"
DB_HELP = "your results database, see `setup`"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="changeling", description="CH4NG3L1NG (changeling): cross-layer fingerprint impersonation detector")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--audit")
        p.add_argument("--report", help="Markdown report path; charts go in <name>_graphs/ next to it")
        p.add_argument("--config", default=None, help=CONFIG_HELP)
        p.add_argument("--llm", action="store_true", help="have a local Ollama model write explanations (needs `ollama serve`)")
        p.add_argument("--llm-model", default=None, help="Ollama model (default qwen2.5:14b; qwen2.5:7b-instruct-q4_K_M is ~3x faster, less accurate)")
        p.add_argument("--llm-redact", action="store_true", help="replace IP addresses before sending to the LLM")
        p.add_argument("--db", help="results database (SQLite) path")

    a = sub.add_parser("analyze", help="analyse a pcap file")
    a.add_argument("pcap")
    common(a)
    a.add_argument("--keylog", help="SSLKEYLOGFILE for decrypting your own TLS traffic")
    a.add_argument("--no-embedded-keys", action="store_true",
                   help="ignore TLS secrets embedded in a pcapng file (used automatically otherwise)")
    a.add_argument("--no-db", action="store_true", help="don't store this run (default store: " + DB_HELP + ")")
    a.add_argument("--reference", help="optional reference table JSON; adds labels only, never changes verdicts")
    a.set_defaults(func=_cmd_analyze)

    st = sub.add_parser("setup", help="show what works on this machine (folders, live capture, local LLM) and how to fix the rest")
    st.set_defaults(func=_cmd_setup)

    g = sub.add_parser("gui", help="start the local dashboard in your browser")
    g.add_argument("--port", type=int, default=None, help="port on 127.0.0.1 (default 8765)")
    g.add_argument("--workdir", help="folder for uploads, audit logs and reports")
    g.add_argument("--no-browser", action="store_true", help="don't open a browser window")
    g.set_defaults(func=_cmd_gui)

    c = sub.add_parser("check-capture", help="check that Wireshark's dumpcap can capture here (prints the fix)")
    c.add_argument("--iface", help="interface to probe (default: the first one dumpcap lists)")
    c.set_defaults(func=_cmd_check_capture)

    lc = sub.add_parser("live-capture", help="capture live with dumpcap in rolling windows; analyze + store at the end")
    lc.add_argument("--iface", required=True, help="interface name as `dumpcap -D` lists it")
    lc.add_argument("--window", type=int, default=30, help="seconds per ring file / preview (10-300, default 30)")
    lc.add_argument("--horizon", type=int, default=10, help="minutes each preview looks back (1-60, default 10)")
    lc.add_argument("--max-minutes", type=int, default=60, help="stop after this many minutes (1-480, default 60)")
    lc.add_argument("--filter", default="tcp or udp", help="capture filter (BPF), default 'tcp or udp'")
    lc.add_argument("--keylog", help="SSLKEYLOGFILE being written by your browser (re-read every window)")
    lc.add_argument("--out-dir", help="capture folder (default data/live/<UTC stamp>; kept afterwards)")
    lc.add_argument("--no-db", action="store_true", help="don't store the final run (default store: " + DB_HELP + ")")
    common(lc)
    lc.set_defaults(func=_cmd_live_capture)

    d = sub.add_parser("demo", help="run the synthetic labeled scenarios")
    common(d)
    d.set_defaults(func=_cmd_demo)

    e = sub.add_parser("evaluate-captures", help="score the detector on labeled real captures")
    e.add_argument("labels", nargs="?", default="captures/labels.yaml")
    e.add_argument("--strict", action="store_true", help="count only FLAGGED as an alert")
    e.add_argument("--config", default=None, help=CONFIG_HELP)
    e.set_defaults(func=_cmd_evaluate_captures)

    i = sub.add_parser("import-labeled", help="analyze the labeled captures and store them WITH their labels")
    i.add_argument("labels", nargs="?", default="captures/labels.yaml")
    i.add_argument("--db", help="results database (default: " + DB_HELP + ")")
    i.add_argument("--audit", help="audit log (JSONL) to append to")
    i.add_argument("--config", default=None, help=CONFIG_HELP)
    i.set_defaults(func=_cmd_import_labeled)

    b = sub.add_parser("build-dataset", help="build a train/test dataset (CSV/JSONL) from the stored runs")
    b.add_argument("--db", help="results database (default: " + DB_HELP + ")")
    b.add_argument("-o", "--output", default="reports/dataset", help="output folder (default reports/dataset)")
    b.add_argument("--format", choices=("csv", "jsonl", "both"), default="both")
    b.add_argument("--seed", type=int, default=42)
    b.add_argument("--test-fraction", type=float, default=0.2)
    b.add_argument("--include-unlabeled", action="store_true", help="also unlabeled runs (blank actual_label)")
    b.set_defaults(func=_cmd_build_dataset)

    s = sub.add_parser("db-summary", help="summarise the results database")
    s.add_argument("--db")
    s.set_defaults(func=_cmd_db_summary)

    x = sub.add_parser("export-csv", help="export a stored run's flows, or an audit log, as CSV")
    x.add_argument("kind", choices=("flows", "audit"))
    x.add_argument("source", nargs="?", help="audit: the audit log (JSONL) to export")
    x.add_argument("--db", help="flows: results database (default: " + DB_HELP + ")")
    x.add_argument("--run", default="latest", help="flows: run id, or 'latest' (default)")
    x.add_argument("-o", "--output", help="output file (default: stdout)")
    x.set_defaults(func=_cmd_export_csv)

    v = sub.add_parser("verify-log", help="check an audit log's hash chain")
    v.add_argument("log")
    v.set_defaults(func=_cmd_verify)
    return parser


def main(argv=None) -> int:
    from changeling.config_manager.config_loader import ConfigError

    args = build_parser().parse_args(argv)
    try:
        if getattr(args, "config", "") is None:
            args.config = str(paths.ensure_user_config())
        return args.func(args)
    except paths.PathsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except ConfigError as exc:        # a broken config.yaml, whichever command read it
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())