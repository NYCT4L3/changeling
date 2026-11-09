"""CSV export (spec 15): flows in the spec's columns, audit log records."""

import csv
import datetime
import io
from dataclasses import replace

import pytest

from changeling.detection.audit_log import append_result, read_log
from changeling.models.flow_fingerprint import FlowFingerprint
from changeling.pipeline import run_pipeline
from changeling.reporting.csv_export import (
    AUDIT_CSV_COLUMNS, FLOW_CSV_COLUMNS, audit_log_to_csv, flows_to_csv, safe_cell,
)
from tests.test_run_view import NOW, _demo_bundles, _view


def _rows(text):
    return list(csv.DictReader(io.StringIO(text)))


def test_flow_csv_header_and_rows():
    view = _view(_demo_bundles())
    text = flows_to_csv(view.flows)
    assert text.splitlines()[0].split(",") == list(FLOW_CSV_COLUMNS)
    assert len(_rows(text)) == len(view.flows)


def test_safe_cell():
    assert safe_cell(None) == "" and safe_cell(True) == "true" and safe_cell(3) == "3"
    for bad in ("=1+1", "+x", "-x", "@x", "\tx", "\rx"):
        assert safe_cell(bad) == "'" + bad


def test_csv_injection_guard():
    view = _view(_demo_bundles())
    flow = replace(view.flows[0], sni='=HYPERLINK("http://x")', user_agent='a,b\n"c"')
    rows = _rows(flows_to_csv([flow]))
    assert len(rows) == 1
    assert rows[0]["sni"].startswith("'=")
    assert rows[0]["user_agent"] == 'a,b\n"c"'


def test_identity_columns():
    view = _view(_demo_bundles())
    flow = replace(view.flows[0], ja4t="64240_2-4-8-1-3_1460_7",
                   user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                   bundle={**view.flows[0].bundle, "originator_ttls": [64]})
    row = _rows(flows_to_csv([flow]))[0]
    assert row["tcp_identity"] == "linux"
    assert row["http_identity"] == "windows"


def test_labels_columns():
    view = _view(_demo_bundles())
    flagged = next(f for f in view.flows if f.verdict == "FLAGGED")
    uncertain = next((f for f in view.flows if f.verdict == "UNCERTAIN" and f.session_id
                      and f.session_id != flagged.session_id), None)
    labels = {flagged.session_id: "spoofed"}
    if uncertain:
        labels[uncertain.session_id] = "benign"
    text = flows_to_csv([f for f in (flagged, uncertain) if f], labels=labels)
    assert text.splitlines()[0].endswith("actual_label,predicted_label,correct")
    rows = _rows(text)
    assert rows[0]["predicted_label"] == "spoofed" and rows[0]["correct"] == "true"
    if uncertain:
        assert rows[1]["predicted_label"] == "uncertain" and rows[1]["correct"] == ""


def test_audit_csv(tmp_path):
    log = tmp_path / "a.jsonl"
    out = run_pipeline(_demo_bundles()[:4], now=NOW)
    for result in out.results[:2]:
        append_result(log, result, now=NOW)
    text = audit_log_to_csv(log)
    rows = _rows(text)
    assert text.splitlines()[0].split(",") == list(AUDIT_CSV_COLUMNS)
    assert [r["hash"] for r in rows] == [r["hash"] for r in read_log(log)]


def test_audit_csv_malformed_line_is_value_error(tmp_path):
    from changeling.reporting.csv_export import audit_log_to_csv
    log = tmp_path / "a.jsonl"
    log.write_text('{"kind": "flow"}\n\n[1, 2]\n', encoding="utf-8")
    with pytest.raises(ValueError, match="line 3"):
        audit_log_to_csv(log)
    log.write_text('{"kind": "flow"}\nnope\n', encoding="utf-8")
    with pytest.raises(ValueError, match="line 2: not valid JSON"):
        audit_log_to_csv(log)
