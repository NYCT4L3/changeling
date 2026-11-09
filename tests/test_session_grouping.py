"""
Tests for Week 6: session grouping and drift detection. Builds FlowFingerprint
records directly (no packets needed -- same style as test_consistency.py),
since both session_grouping functions only ever look at bundle fields.
"""

import datetime

from crosslayer.detection.session_grouping import detect_session_drift, group_into_sessions, session_key
from crosslayer.models.flow_fingerprint import FlowFingerprint

BASE_TIME = datetime.datetime(2026, 1, 1, 12, 0, 0)


def _bundle(flow_id: str, seconds_offset: int = 0, **overrides) -> FlowFingerprint:
    defaults = dict(
        flow_id=flow_id,
        protocol="tcp",
        captured_at=BASE_TIME + datetime.timedelta(seconds=seconds_offset),
        src_ip="203.0.113.5",
        ja4t="64240_2-1-3-1-1-4_1460_8",
        ja4="t13d1516h2",
    )
    defaults.update(overrides)
    return FlowFingerprint(**defaults)


# ---------------------------------------------------------------------------
# session_key
# ---------------------------------------------------------------------------

def test_session_key_none_when_src_ip_missing():
    bundle = _bundle("f1", src_ip="")
    assert session_key(bundle) is None


def test_session_key_none_when_no_tls_fingerprint():
    bundle = _bundle("f1", ja4=None, ja4q=None)
    assert session_key(bundle) is None


def test_session_key_uses_ja4q_when_no_ja4():
    bundle = _bundle("f1", ja4=None, ja4q="q13d1516h2")
    key = session_key(bundle)
    assert key == ("203.0.113.5", bundle.ja4t, "q13d1516h2")


# ---------------------------------------------------------------------------
# group_into_sessions
# ---------------------------------------------------------------------------

def test_group_into_sessions_groups_matching_flows_together():
    bundles = [
        _bundle("f1", seconds_offset=0),
        _bundle("f2", seconds_offset=10),
        _bundle("f3", seconds_offset=20),
    ]
    sessions = group_into_sessions(bundles)
    assert len(sessions) == 1
    assert sessions[0].flow_count == 3


def test_group_into_sessions_keeps_different_clients_on_shared_ip_separate():
    """The core proof: two different devices (different JA4T/JA4, same
    product of NAT) sharing one IP must NOT be merged into one session."""
    laptop = _bundle("f1", src_ip="203.0.113.5", ja4t="64240_2-1-3-1-1-4_1460_8", ja4="t13d1516h2")
    phone = _bundle("f2", src_ip="203.0.113.5", ja4t="65535_2-4-8-1-3_1400_7", ja4="t13d1922h2")

    sessions = group_into_sessions([laptop, phone])

    assert len(sessions) == 2
    assert {s.src_ip for s in sessions} == {"203.0.113.5"}  # same IP
    assert sessions[0].client_tcp_fingerprint != sessions[1].client_tcp_fingerprint  # different devices


def test_group_into_sessions_excludes_flows_with_insufficient_signal():
    tcp_only = _bundle("f1", ja4=None, ja4q=None)  # no TLS ever observed on this flow
    sessions = group_into_sessions([tcp_only])
    assert sessions == []


def test_group_into_sessions_separates_different_source_ips():
    bundle_a = _bundle("f1", src_ip="203.0.113.5")
    bundle_b = _bundle("f2", src_ip="198.51.100.9")
    sessions = group_into_sessions([bundle_a, bundle_b])
    assert len(sessions) == 2


# ---------------------------------------------------------------------------
# detect_session_drift
# ---------------------------------------------------------------------------

def _session_of(*bundles: FlowFingerprint):
    sessions = group_into_sessions(list(bundles))
    assert len(sessions) == 1
    return sessions[0]


def test_drift_empty_for_single_flow_session():
    session = _session_of(_bundle("f1"))
    assert detect_session_drift(session) == []


def test_drift_empty_when_nothing_changes():
    session = _session_of(
        _bundle("f1", seconds_offset=0, user_agent="Mozilla/5.0 Chrome/120.0", ja4h="ge11cn020000_abc123456789"),
        _bundle("f2", seconds_offset=10, user_agent="Mozilla/5.0 Chrome/120.0", ja4h="ge11cn020000_abc123456789"),
    )
    assert detect_session_drift(session) == []


def test_drift_flags_user_agent_change():
    session = _session_of(
        _bundle("f1", seconds_offset=0, user_agent="Mozilla/5.0 Chrome/120.0"),
        _bundle("f2", seconds_offset=10, user_agent="curl/8.4.0"),
    )
    events = detect_session_drift(session)
    assert len(events) == 1
    assert events[0].field_name == "user_agent"
    assert events[0].flow_id == "f2"
    assert events[0].baseline_value == "Mozilla/5.0 Chrome/120.0"
    assert events[0].observed_value == "curl/8.4.0"


def test_drift_flags_ja4h2_change():
    session = _session_of(
        _bundle("f1", seconds_offset=0, ja4h2="h2_04_5daf3f1ccea5"),
        _bundle("f2", seconds_offset=10, ja4h2="h2_03_b3d448b88ab0"),
    )
    events = detect_session_drift(session)
    assert len(events) == 1
    assert events[0].field_name == "ja4h2"


def test_per_request_ja4h_differences_are_not_drift():
    # Real Chrome: a GET page load, a POST beacon and a cookie-bearing GET in
    # one session, all on the same HTTP/2 stack. Not drift.
    session = _session_of(
        _bundle("f1", seconds_offset=0, ja4h="ge20nn13enus_0c2c1d640f3e_000000000000_000000000000",
                ja4h2="h2_04_5daf3f1ccea5"),
        _bundle("f2", seconds_offset=5, ja4h="po20nn10enus_0136a3d10b7b_000000000000_000000000000",
                ja4h2="h2_04_5daf3f1ccea5"),
        _bundle("f3", seconds_offset=9, ja4h="ge20cr11enus_33778c32ea55_173b47b6b6ae_1c6ccf061117",
                ja4h2="h2_04_5daf3f1ccea5"),
    )
    assert detect_session_drift(session) == []


def test_drift_compares_against_earliest_flow_as_baseline_regardless_of_list_order():
    # f2 is appended before f1 here, but f1 has the earlier captured_at --
    # detect_session_drift must sort by time, not trust insertion order.
    later = _bundle("f2", seconds_offset=10, user_agent="curl/8.4.0")
    earlier = _bundle("f1", seconds_offset=0, user_agent="Mozilla/5.0 Chrome/120.0")
    session = _session_of(later, earlier)

    events = detect_session_drift(session)

    assert len(events) == 1
    assert events[0].baseline_value == "Mozilla/5.0 Chrome/120.0"
    assert events[0].flow_id == "f2"

def test_quic_flow_gets_a_session_key_without_ja4t():
    bundle = _bundle("q1", protocol="udp", ja4t=None, ja4=None, ja4q="q13d0310h3_aaaaaaaaaaaa_bbbbbbbbbbbb")
    assert session_key(bundle) == ("203.0.113.5", "", "q13d0310h3_aaaaaaaaaaaa_bbbbbbbbbbbb")


def test_quic_and_tcp_flows_from_same_ip_stay_separate_sessions():
    tcp = _bundle("t1")
    quic = _bundle("q1", protocol="udp", ja4t=None, ja4=None, ja4q="q13d0310h3_aaaaaaaaaaaa_bbbbbbbbbbbb")
    assert len(group_into_sessions([tcp, quic])) == 2


# ---- why a flow was left out of every session (drives the CLI/GUI note) ----

def _ff(**kw):
    from datetime import datetime, timezone
    from crosslayer.models.flow_fingerprint import FlowFingerprint
    base = dict(flow_id="f", captured_at=datetime(2026, 1, 1, tzinfo=timezone.utc), protocol="tcp", src_ip="10.0.0.1", ja4t="64240_2-4-8-1-3_1460_7",
                ja4="t13d1516h2_8daaf6152771_e5627efa2ab1")
    base.update(kw)
    return FlowFingerprint(**base)


def test_unattributed_reason_matches_session_key():
    from crosslayer.detection.session_grouping import unattributed_reason, session_key
    cases = {
        "grouped": _ff(),
        "not_tls": _ff(ja4=None),                          # full TCP handshake, plaintext protocol (ANCP sample)
        "not_tls_udp": _ff(protocol="udp", ja4t=None, ja4=None),   # e.g. plain DNS
        "midstream": _ff(ja4t=None, ja4=None),             # no SYN, no ClientHello
        "midstream_tls": _ff(ja4t=None),                   # ClientHello seen, SYN missed
        "no_client": _ff(src_ip=""),
    }
    expected = {"grouped": None, "not_tls": "not_tls", "not_tls_udp": "not_tls", "midstream": "midstream",
                "midstream_tls": "midstream", "no_client": "midstream"}
    for name, bundle in cases.items():
        reason = unattributed_reason(bundle)
        assert reason == expected[name], name
        assert (reason is None) == (session_key(bundle) is not None), name


def test_unattributed_note_names_each_reason():
    from crosslayer.reporting.explanation import unattributed_note
    assert unattributed_note([_ff()]) is None
    note = unattributed_note([_ff(ja4=None)])
    assert note.startswith("1 of 1 flows were not judged")
    assert "no TLS or QUIC" in note and "mid-connection" not in note   # the ANCP capture's real cause
    note = unattributed_note([_ff(), _ff(ja4=None), _ff(ja4t=None, ja4=None), _ff(ja4t=None)])
    assert note.startswith("3 of 4 flows were not judged") and "1 carried no TLS or QUIC" in note
    assert "2 began mid-connection" in note
