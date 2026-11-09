"""
CSV export (spec section 15) -- flows in the spec's recommended columns, and
audit-log records. DISPLAY ONLY: every value is copied from a RunView row or
an audit record; nothing is recomputed into a verdict.

Columns the spec names that need a definition here:
  tls_identity / tcp_identity / http_identity
      the OS family each layer implies, via detection/os_stack_table.py (the
      same translation the OS check uses): the single-OS TLS stack, the TCP
      option layout + TTL band, and the User-Agent platform. Blank = that layer
      implies no OS (most TLS stacks run everywhere).
  risk_score         the detector's score for the flow.
  consistency_score  passed / applicable x 100 -- a display number, never
                     used for a decision; blank when no check was applicable.
  mismatch_layer     the flow's layer-pair mismatch class (subscores.py).
  actual_label / predicted_label / correct   only when labels are passed:
      predicted = spoofed (FLAGGED, SUSPICIOUS) | benign (CONSISTENT) |
      uncertain (UNCERTAIN); an "anomalous" actual label counts as spoofed;
      `correct` is blank for uncertain or unlabeled rows.

Missing values are blank cells, never guesses.

CSV/formula injection: SNI, Host, User-Agent and certificate names are
attacker-controlled. A cell starting with = + - @ TAB or CR is prefixed with
a single quote so a spreadsheet shows it as text instead of running it.
"""

import csv
import io
import json
from pathlib import Path
from typing import Mapping, Optional

from crosslayer.detection.os_stack_table import tcp_os_family, tls_stack_os_family, user_agent_os_family

FLOW_CSV_COLUMNS = (
    "timestamp", "flow_id", "session_id", "protocol", "source_ip", "source_port", "destination_ip",
    "destination_port", "sni", "host", "user_agent", "ja4", "ja4s", "ja4t", "ja4q", "ja4h", "ja4h2", "ja4x",
    "tls_version", "alpn_selected", "http_version", "decrypted", "cert_subject_cn", "cert_issuer",
    "cert_signature_algorithm", "cert_public_key", "tls_identity", "tcp_identity", "http_identity",
    "verdict", "risk_score", "consistency_score", "applicable_checks", "failed_checks", "mismatch_layer",
)
LABEL_COLUMNS = ("actual_label", "predicted_label", "correct")
AUDIT_CSV_COLUMNS = (
    "logged_at", "kind", "id", "verdict", "score", "applicable_checks", "failed_checks", "flow_count",
    "drift_events", "session_checks_failed", "prev_hash", "hash",
)
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
_PREDICTED = {"FLAGGED": "spoofed", "SUSPICIOUS": "spoofed", "CONSISTENT": "benign", "UNCERTAIN": "uncertain"}


def safe_cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def _write(columns, rows) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([safe_cell(row.get(c)) for c in columns])
    return buffer.getvalue()


def identities(flow) -> dict:
    """The OS family each layer of one FlowRow points to (os_stack_table),
    None when that layer says nothing. Display only (CSV, GUI layer grid)."""
    families, _ = tcp_os_family(flow.ja4t, flow.bundle.get("originator_ttls"))
    stack = tls_stack_os_family(flow.ja4)
    return {
        "tcp_identity": "/".join(sorted(families)) if families else None,
        "tls_identity": stack[0] if stack else None,
        "http_identity": user_agent_os_family(flow.user_agent),
    }


def _label_cells(flow, labels: Mapping[str, str]) -> dict:
    actual = labels.get(flow.session_id) if flow.session_id else None
    predicted = _PREDICTED.get(flow.verdict) if flow.verdict else None
    correct = None
    if actual and predicted and predicted != "uncertain":
        truth = "spoofed" if actual in ("spoofed", "anomalous") else actual
        correct = predicted == truth
    return {"actual_label": actual, "predicted_label": predicted, "correct": correct}


def flow_row(f, labels: Optional[Mapping[str, str]] = None) -> dict:
    """One FlowRow as a dict of spec-15 columns (+ label columns when
    `labels` is given). Raw values: the CSV writer applies safe_cell, the
    dataset JSONL keeps them as they are."""
    b = f.bundle
    row = {
        "timestamp": f.captured_at, "flow_id": f.flow_id, "session_id": f.session_id, "protocol": f.protocol,
        "source_ip": f.src_ip, "source_port": f.src_port, "destination_ip": f.dst_ip,
        "destination_port": f.dst_port, "sni": f.sni, "host": f.http_host, "user_agent": f.user_agent,
        "ja4": f.ja4, "ja4s": f.ja4s, "ja4t": f.ja4t, "ja4q": f.ja4q, "ja4h": f.ja4h, "ja4h2": f.ja4h2,
        "ja4x": f.ja4x, "tls_version": b.get("tls_version_code"), "alpn_selected": b.get("alpn_selected"),
        "http_version": b.get("http_version_family"), "decrypted": f.decrypted,
        "cert_subject_cn": b.get("cert_subject_common_name"), "cert_issuer": b.get("cert_issuer"),
        "cert_signature_algorithm": b.get("cert_signature_algorithm"),
        "cert_public_key": b.get("cert_public_key"),
        **identities(f),
        "verdict": f.verdict, "risk_score": f.score,
        "consistency_score": round(f.passed / f.applicable * 100, 1) if f.applicable else None,
        "applicable_checks": f.applicable if f.verdict else None,
        "failed_checks": ";".join(f.failed_checks), "mismatch_layer": f.mismatch_class if f.verdict else None,
    }
    if labels is not None:
        row.update(_label_cells(f, labels))
    return row


def flows_to_csv(flows, labels: Optional[Mapping[str, str]] = None) -> str:
    columns = FLOW_CSV_COLUMNS + (LABEL_COLUMNS if labels is not None else ())
    return _write(columns, [flow_row(f, labels) for f in flows])


def audit_log_to_csv(path: Path, skip_partial_tail: bool = False) -> str:
    """One row per audit record. ValueError("line N: ...") for a line that
    is not UTF-8, not a JSON object, or has fields of the wrong type (never a
    traceback: audit logs can be hand-edited or hostile)."""
    rows = []
    with Path(path).open("rb") as handle:
        for number, raw in enumerate(handle, start=1):
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError(f"line {number}: not valid UTF-8") from None
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except ValueError:
                if skip_partial_tail and not line.endswith("\n"):
                    break   # the GUI: a record a running job is still appending
                raise ValueError(f"line {number}: not valid JSON") from None
            if not isinstance(r, dict):
                raise ValueError(f"line {number}: not a JSON object")
            try:
                rows.append({
                    **{k: r.get(k) for k in ("logged_at", "kind", "id", "verdict", "score", "applicable_checks",
                                             "flow_count", "prev_hash", "hash")},
                    "failed_checks": ";".join(r.get("failed_checks") or []),
                    "drift_events": ";".join(f"{d.get('field')}@{d.get('flow_id')}" for d in r.get("drift_events") or []),
                    "session_checks_failed": ";".join(c["check"] for c in r.get("session_checks") or []
                                                      if c.get("applicable") and not c.get("passed")),
                })
            except (TypeError, AttributeError, KeyError):
                raise ValueError(f"line {number}: a field has the wrong type") from None
    return _write(AUDIT_CSV_COLUMNS, rows)
