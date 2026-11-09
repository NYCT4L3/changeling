"""
Evaluation against labeled REAL captures (the synthetic scenarios in
changeling/dataset only measure rule logic).

A labels file (YAML, default captures/labels.yaml) lists one entry per
capture. Each capture holds ONE client's traffic, recorded on purpose for
one label -- scripts/capture_labeled.py records them and appends the entry:

    captures:
      - name: spoof-safari-on-linux-20261104-2130
        pcap: spoof-safari-on-linux-20261104-2130.pcap        # relative to this file
        keylog: spoof-safari-on-linux-20261104-2130.keys.log  # optional
        category: spoofed            # benign | spoofed | anomalous | unknown
        expect: SUSPICIOUS           # optional exact verdict; a mismatch is listed
        scope: keylog                # default when a keylog is given; else "targets"
        targets: [example.com]       # hostnames (used by scope: targets); ["*"] = all
        note: curl-impersonate safari180 on Linux

Scope. A capture always picks up background traffic (browser sync,
updates) that is NOT what the label describes; counting it under a
"spoofed" label would invent false negatives. Only in-scope sessions are
scored; the rest are counted as out of scope, never hidden.

  - scope: keylog (default with a keylog). The capture script gives every
    capture a fresh key log that ONLY the labeled client writes. A flow is
    the client's iff its ClientHello random is in that file (TCP), or it
    decrypted with it (QUIC, whose ClientHello sits inside encrypted-looking
    Initial packets). Cryptographic attribution: background apps can't
    match. Pcapng-embedded secrets are NOT used for ownership.
    Why not hostnames: the first real capture (2026-11-04) had a background
    Chrome open github.com -- a target -- during a Safari-impersonation
    run, and hostname scope counted that benign session as a missed spoof.
  - scope: targets. Sessions with a flow whose SNI or Host is a target (or
    a subdomain of one). For captures without a key log, e.g. a phone on a
    hotspot. ["*"] = everything. A flow with neither SNI nor Host is out of
    scope unless targets is ["*"].

Scoring uses EvaluationReport.record, the same policy as the synthetic
evaluation (lenient: SUSPICIOUS/FLAGGED alert; UNCERTAIN = abstention).
Nothing is written to the results database: this is measurement, and the
same capture evaluated twice must not be stored twice.

Core path: verdicts come from analyze_session only; labels are read after
the fact and never reach the detector.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from changeling.detection.scoring import DEFAULT_SCORING, ScoringConfig
from changeling.detection.session_grouping import group_into_sessions
from changeling.detection.session_scoring import analyze_session
from changeling.evaluation.metrics import LENIENT_ALERTS, STRICT_ALERTS, EvaluationReport
from changeling.models.flow_fingerprint import FlowFingerprint

CATEGORIES = ("benign", "spoofed", "anomalous", "unknown")
SCOPES = ("keylog", "targets")
VERDICTS = ("CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED")
DEFAULT_LABELS_PATH = Path("captures/labels.yaml")


class LabelsError(ValueError):
    """The labels file is malformed; the message says which entry and why."""


@dataclass
class CaptureLabel:
    name: str
    pcap: Path
    category: str
    targets: list[str]
    keylog: Optional[Path] = None
    scope: str = "targets"           # "keylog" | "targets"
    expect: Optional[str] = None
    note: str = ""


@dataclass
class CaptureOutcome:
    label: CaptureLabel
    verdicts: list[tuple[str, str]] = field(default_factory=list)   # (session_id, verdict), in scope
    out_of_scope_sessions: int = 0
    flows: int = 0
    decrypted_flows: int = 0
    owned_flows: int = 0          # flows attributed to the label's key log (scope: keylog)
    error: Optional[str] = None


def load_labels(path) -> list[CaptureLabel]:
    import yaml

    path = Path(path)
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = data.get("captures") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise LabelsError(f"{path}: expected a top-level 'captures:' list")
    base = path.parent
    labels, seen = [], set()
    for i, entry in enumerate(entries):
        where = f"{path}: entry {i + 1}"
        if not isinstance(entry, dict):
            raise LabelsError(f"{where}: not a mapping")
        name = str(entry.get("name") or "").strip()
        if not name or name in seen:
            raise LabelsError(f"{where}: missing or duplicate 'name'")
        seen.add(name)
        category = entry.get("category")
        if category not in CATEGORIES:
            raise LabelsError(f"{where} ({name}): category must be one of {', '.join(CATEGORIES)}")
        expect = entry.get("expect")
        if expect is not None and expect not in VERDICTS:
            raise LabelsError(f"{where} ({name}): expect must be one of {', '.join(VERDICTS)}")
        scope = entry.get("scope") or ("keylog" if entry.get("keylog") else "targets")
        if scope not in SCOPES:
            raise LabelsError(f"{where} ({name}): scope must be one of {', '.join(SCOPES)}")
        if scope == "keylog" and not entry.get("keylog"):
            raise LabelsError(f"{where} ({name}): scope keylog needs a 'keylog' file")
        targets = entry.get("targets") or []
        if isinstance(targets, str):
            targets = [targets]
        if not all(isinstance(t, str) and t.strip() for t in targets) or (scope == "targets" and not targets):
            raise LabelsError(f"{where} ({name}): 'targets' must list hostnames, or [\"*\"] for all traffic")
        if not entry.get("pcap"):
            raise LabelsError(f"{where} ({name}): missing 'pcap'")
        labels.append(CaptureLabel(
            name=name, pcap=base / entry["pcap"], category=category,
            targets=[t.strip().lower().rstrip(".") for t in targets],
            keylog=base / entry["keylog"] if entry.get("keylog") else None,
            expect=expect, note=str(entry.get("note") or ""), scope=scope))
    return labels


def flow_in_scope(bundle: FlowFingerprint, targets: list[str]) -> bool:
    if "*" in targets:
        return True
    for host in (bundle.sni, bundle.http_host_header):
        if not host:
            continue
        host = host.lower().rstrip(".").split(":")[0]
        if any(host == t or host.endswith("." + t) for t in targets):
            return True
    return False


@dataclass
class LoadedCapture:
    bundles: list[FlowFingerprint]
    owned_flow_ids: set[str] = field(default_factory=set)   # flows attributed to the label's key log


def _load_capture(label: CaptureLabel) -> LoadedCapture:
    """Default loader: the same steps as `cli analyze`, plus key-log ownership."""
    from changeling.capture.flow_manager import create_flows
    from changeling.capture.traffic_capture import load_pcap
    from changeling.fingerprinting.bundle import build_flow_fingerprints
    from changeling.fingerprinting.tls_decrypt import load_keylog, resolve_keylog
    from changeling.fingerprinting.tls_fingerprint import find_client_hello_bytes
    from changeling.fingerprinting.tls_parser import parse_client_hello

    keylog, _ = resolve_keylog(label.pcap, label.keylog)
    flows = list(create_flows(load_pcap(str(label.pcap))).values())
    bundles = build_flow_fingerprints(flows, keylog)
    owned: set[str] = set()
    if label.keylog is not None:
        own = load_keylog(label.keylog)
        randoms = {r for by_random in own.entries.values() for r in by_random}
        by_id = {b.flow_id: b for b in bundles}
        for flow in flows:
            bundle = by_id.get(flow.flow_id)
            if bundle is not None and bundle.protocol == "quic":
                if bundle.decrypted:
                    owned.add(flow.flow_id)
                continue
            raw = find_client_hello_bytes(flow)
            hello = parse_client_hello(raw) if raw else None
            if hello is not None and hello.random in randoms:
                owned.add(flow.flow_id)
    return LoadedCapture(bundles, owned)


def session_in_scope(flows: list[FlowFingerprint], label: CaptureLabel, owned_flow_ids: set[str]) -> bool:
    if label.scope == "keylog":
        return any(b.flow_id in owned_flow_ids for b in flows)
    return any(flow_in_scope(b, label.targets) for b in flows)


def evaluate_captures(labels: list[CaptureLabel], strict: bool = False, scoring: ScoringConfig = DEFAULT_SCORING,
                      loader: Callable[[CaptureLabel], LoadedCapture] = _load_capture,
                      ) -> tuple[EvaluationReport, list[CaptureOutcome]]:
    alerts = STRICT_ALERTS if strict else LENIENT_ALERTS
    report = EvaluationReport()
    outcomes = []
    for label in labels:
        outcome = CaptureOutcome(label)
        outcomes.append(outcome)
        if not label.pcap.is_file():
            outcome.error = f"capture file not found: {label.pcap}"
            continue
        if label.keylog is not None and not label.keylog.is_file():
            outcome.error = f"key log not found: {label.keylog}"
            continue
        loaded = loader(label)
        bundles = loaded.bundles
        outcome.flows = len(bundles)
        outcome.decrypted_flows = sum(1 for b in bundles if b.decrypted)
        outcome.owned_flows = len(loaded.owned_flow_ids)
        for session in group_into_sessions(bundles):
            if not session_in_scope(session.flows, label, loaded.owned_flow_ids):
                outcome.out_of_scope_sessions += 1
                continue
            result = analyze_session(session, scoring)
            outcome.verdicts.append((result.session_id, result.verdict))
            report.record(label.name, label.category, label.expect, result.verdict, alerts)
    return report, outcomes
