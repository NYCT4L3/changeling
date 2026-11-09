"""Tests for the reference table, safe refresh, enrichment, and the import boundary."""

import ast
import datetime
import json
from pathlib import Path

import pytest

from changeling.detection.reference_enrichment import enrich_session_result
from changeling.detection.session_grouping import group_into_sessions
from changeling.detection.session_scoring import analyze_session
from changeling.models.flow_fingerprint import FlowFingerprint
from changeling.reference.reference_db import ReferenceFormatError, ReferenceTable
from changeling.reference.reference_refresh import (
    fetch_from_file,
    is_stale,
    refresh_reference_table,
)

JA4T = "64240_2-1-3-1-1-4_1460_8"
BASE = datetime.datetime(2026, 1, 1, 12, 0, 0)
SEED = Path(__file__).resolve().parent.parent / "changeling" / "reference" / "reference_table.json"
DETECTION_DIR = Path(__file__).resolve().parent.parent / "changeling" / "detection"


def _valid_json(entries=None, version=1):
    if entries is None:
        entries = [{"layer": "ja4t", "fingerprint": JA4T, "label": "Win11", "source": "test"}]
    return json.dumps({"version": version, "refreshed_at": None, "entries": entries})


def _bundle(flow_id="f1", offset=0, **overrides):
    defaults = dict(
        flow_id=flow_id, protocol="tcp", captured_at=BASE + datetime.timedelta(seconds=offset),
        src_ip="203.0.113.5", ja4t=JA4T, ja4="t13d1516h2",
        sni="example.com", http_host_header="example.com", alpn_selected="http/1.1",
        http_version_family="http1", user_agent="Mozilla/5.0 Chrome/120.0", ja4h="ge11cn020000_aaaaaaaaaaaa",
    )
    defaults.update(overrides)
    return FlowFingerprint(**defaults)


# ---------- reference_db ----------

def test_seed_file_loads_with_one_validated_entry():
    table = ReferenceTable.load(SEED)
    assert len(table) == 1
    assert table.lookup("ja4t", JA4T) is not None


def test_lookup_none_and_unknown_return_none():
    table = ReferenceTable.from_json(_valid_json())
    assert table.lookup("ja4t", None) is None
    assert table.lookup("ja4t", "nope") is None
    assert table.lookup("ja4", JA4T) is None  # layer matters


@pytest.mark.parametrize("bad", [
    "not json",
    "[]",
    _valid_json(version=2),
    json.dumps({"version": 1, "entries": "x"}),
    _valid_json([{"layer": "ja4t", "fingerprint": "a", "label": "b"}]),                       # missing source
    _valid_json([{"layer": "bogus", "fingerprint": "a", "label": "b", "source": "s"}]),       # unknown layer
    _valid_json([{"layer": "ja4t", "fingerprint": "", "label": "b", "source": "s"}]),         # empty field
    _valid_json(["str"]),
])
def test_malformed_tables_are_rejected(bad):
    with pytest.raises(ReferenceFormatError):
        ReferenceTable.from_json(bad)


def test_json_round_trip():
    table = ReferenceTable.from_json(_valid_json())
    again = ReferenceTable.from_json(table.to_json())
    assert again.entries == table.entries


# ---------- refresh ----------

def test_refresh_writes_valid_table_and_stamps_time(tmp_path):
    target = tmp_path / "ref.json"
    now = datetime.datetime(2026, 5, 1, tzinfo=datetime.timezone.utc)
    result = refresh_reference_table(lambda: _valid_json(), target, now=now)
    assert result.ok and result.entry_count == 1
    assert ReferenceTable.load(target).refreshed_at == now.isoformat()
    assert not list(tmp_path.glob(".reference_*.tmp"))  # no temp litter


def test_refresh_keeps_existing_file_when_payload_invalid(tmp_path):
    target = tmp_path / "ref.json"
    target.write_text(_valid_json(), encoding="utf-8")
    before = target.read_text(encoding="utf-8")
    result = refresh_reference_table(lambda: "garbage", target)
    assert not result.ok and result.kept_existing
    assert "validation failed" in result.error
    assert target.read_text(encoding="utf-8") == before


def test_refresh_keeps_existing_file_when_fetch_fails(tmp_path):
    target = tmp_path / "ref.json"
    target.write_text(_valid_json(), encoding="utf-8")
    before = target.read_text(encoding="utf-8")

    def boom():
        raise OSError("network down")

    result = refresh_reference_table(boom, target)
    assert not result.ok and result.kept_existing
    assert "fetch failed" in result.error
    assert target.read_text(encoding="utf-8") == before


def test_refresh_from_local_file_source(tmp_path):
    src = tmp_path / "feed.json"
    src.write_text(_valid_json(), encoding="utf-8")
    target = tmp_path / "out" / "ref.json"
    assert refresh_reference_table(fetch_from_file(src), target).ok
    assert target.exists()


def test_is_stale_cases(tmp_path):
    target = tmp_path / "ref.json"
    assert is_stale(target)                                   # missing
    target.write_text(_valid_json(), encoding="utf-8")
    assert is_stale(target)                                   # never stamped
    now = datetime.datetime(2026, 5, 1, tzinfo=datetime.timezone.utc)
    refresh_reference_table(lambda: _valid_json(), target, now=now)
    assert not is_stale(target, 30, now=now + datetime.timedelta(days=10))
    assert is_stale(target, 30, now=now + datetime.timedelta(days=31))


# ---------- enrichment ----------

def test_enrichment_adds_labels_without_changing_verdict():
    table = ReferenceTable.from_json(_valid_json())
    session = group_into_sessions([_bundle("f1"), _bundle("f2", 10, user_agent="curl/8.4.0")])[0]
    base = analyze_session(session)
    enriched = enrich_session_result(base, session.flows, table)
    assert enriched.verdict == base.verdict == "SUSPICIOUS"
    assert "Win11" in enriched.label_summary()


def test_no_match_has_same_verdict_as_match():
    matching = ReferenceTable.from_json(_valid_json())
    empty = ReferenceTable()
    session = group_into_sessions([_bundle("f1"), _bundle("f2", 10)])[0]
    base = analyze_session(session)
    a = enrich_session_result(base, session.flows, matching)
    b = enrich_session_result(base, session.flows, empty)
    assert a.verdict == b.verdict == "CONSISTENT"
    assert b.label_summary() == "no reference matches"


def test_enriched_result_is_frozen_and_verdict_read_only():
    table = ReferenceTable()
    session = group_into_sessions([_bundle("f1")])[0]
    enriched = enrich_session_result(analyze_session(session), session.flows, table)
    with pytest.raises(Exception):
        enriched.verdict = "CONSISTENT"
    with pytest.raises(Exception):
        enriched.base = None


# ---------- boundary ----------

def _imports(path: Path) -> set[str]:
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_only_reference_enrichment_imports_src_reference():
    offenders = []
    for path in sorted(DETECTION_DIR.glob("*.py")):
        if path.name == "reference_enrichment.py":
            continue
        if any(n == "changeling.reference" or n.startswith("changeling.reference.") for n in _imports(path)):
            offenders.append(path.name)
    assert offenders == []


def test_enrichment_is_the_one_allowed_importer():
    mods = _imports(DETECTION_DIR / "reference_enrichment.py")
    assert any(m.startswith("changeling.reference") for m in mods)

def test_fetch_from_url_rejects_non_http_schemes():
    import pytest
    from changeling.reference.reference_refresh import fetch_from_url
    with pytest.raises(ValueError):
        fetch_from_url("file:///etc/passwd")
