"""Tests for the hash-chained audit log."""

import datetime
import json

from changeling.detection.audit_log import GENESIS_HASH, append_result, read_log, verify_log
from changeling.detection.session_grouping import group_into_sessions
from changeling.detection.session_scoring import analyze_session
from changeling.models.flow_fingerprint import FlowFingerprint

BASE = datetime.datetime(2026, 1, 1, 12, 0, 0)
NOW = datetime.datetime(2026, 6, 1, tzinfo=datetime.timezone.utc)


def _bundle(flow_id, offset=0, **overrides):
    defaults = dict(
        flow_id=flow_id, protocol="tcp", captured_at=BASE + datetime.timedelta(seconds=offset),
        src_ip="203.0.113.5", ja4t="64240_2-1-3-1-1-4_1460_8", ja4="t13d1516h2",
        sni="example.com", http_host_header="example.com", alpn_selected="http/1.1",
        http_version_family="http1", user_agent="Mozilla/5.0 Chrome/120.0", ja4h="ge11cn020000_aaaaaaaaaaaa",
    )
    defaults.update(overrides)
    return FlowFingerprint(**defaults)


def _result(drift=False):
    second = _bundle("f2", 10, user_agent="curl/8.4.0") if drift else _bundle("f2", 10)
    return analyze_session(group_into_sessions([_bundle("f1"), second])[0])


def test_append_records_verdict_and_reasons(tmp_path):
    log = tmp_path / "audit.jsonl"
    record = append_result(log, _result(drift=True), now=NOW)
    assert record["verdict"] == "SUSPICIOUS"
    assert "drift:user_agent" in record["failed_checks"]
    assert record["drift_events"][0]["field"] == "user_agent"
    assert record["prev_hash"] == GENESIS_HASH
    assert read_log(log)[0]["hash"] == record["hash"]


def test_chain_links_records_and_verifies(tmp_path):
    log = tmp_path / "audit.jsonl"
    first = append_result(log, _result(), now=NOW)
    second = append_result(log, _result(drift=True), now=NOW)
    assert second["prev_hash"] == first["hash"]
    assert verify_log(log) == (True, None)


def test_chain_continues_across_reopen(tmp_path):
    log = tmp_path / "audit.jsonl"
    first = append_result(log, _result(), now=NOW)
    again = append_result(log, _result(), now=NOW)  # fresh call re-reads the file
    assert again["prev_hash"] == first["hash"]


def test_editing_a_record_is_detected(tmp_path):
    log = tmp_path / "audit.jsonl"
    for _ in range(3):
        append_result(log, _result(drift=True), now=NOW)
    lines = log.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["verdict"] = "CONSISTENT"  # attacker downgrades a verdict
    lines[1] = json.dumps(record, sort_keys=True)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert verify_log(log) == (False, 2)


def test_deleting_a_record_is_detected(tmp_path):
    log = tmp_path / "audit.jsonl"
    for _ in range(3):
        append_result(log, _result(), now=NOW)
    lines = log.read_text(encoding="utf-8").splitlines()
    log.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    assert verify_log(log) == (False, 2)


def test_garbage_line_is_detected_and_missing_log_is_ok(tmp_path):
    log = tmp_path / "audit.jsonl"
    assert verify_log(log) == (True, None)
    log.write_text("not json\n", encoding="utf-8")
    assert verify_log(log) == (False, 1)