"""
Tests for HTTP/2 SETTINGS-frame fingerprinting (JA4H2 — a project-specific
fingerprint, not a FoxIO-defined one; see extract_ja4h2()'s docstring).
Builds synthetic HTTP/2 connection prefaces + SETTINGS frames by hand to test
against.
"""
import struct

import pytest
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from changeling.capture.flow_manager import create_flows
from changeling.fingerprinting.http2_parser import (
    CONNECTION_PREFACE,
    parse_settings_frame,
    strip_connection_preface,
)
from changeling.fingerprinting.http_fingerprint import (
    analyze_http2_settings_frame,
    extract_http2_features,
    extract_ja4h2,
    find_http2_settings_bytes,
)


def _build_settings_frame(settings: list[tuple[int, int]]) -> bytes:
    payload = b"".join(struct.pack("!HI", sid, val) for sid, val in settings)
    header = len(payload).to_bytes(3, "big") + bytes([0x04]) + bytes([0x00]) + bytes([0, 0, 0, 0])
    return header + payload


def _flow_with_h2_settings(settings: list[tuple[int, int]]):
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="S")
    syn.time = 1_699_999_999.0

    preface_and_frame = CONNECTION_PREFACE + _build_settings_frame(settings)
    pkt = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="PA") / Raw(load=preface_and_frame)
    pkt.time = 1_700_000_000.0

    flows = create_flows([syn, pkt])
    return next(iter(flows.values()))


def test_strip_connection_preface_removes_fixed_bytes():
    data = CONNECTION_PREFACE + b"REST"
    assert strip_connection_preface(data) == b"REST"


def test_strip_connection_preface_passthrough_without_preface():
    data = b"\x00\x00\x06\x04\x00\x00\x00\x00\x00"
    assert strip_connection_preface(data) == data


def test_parse_settings_frame_extracts_id_value_pairs_in_order():
    settings = [(0x0003, 100), (0x0004, 65535), (0x0001, 4096)]
    raw = _build_settings_frame(settings)

    frame = parse_settings_frame(raw)
    assert frame is not None
    assert frame.settings == settings


def test_parse_settings_frame_returns_none_for_non_settings_type():
    # frame type 0x01 = HEADERS, not SETTINGS
    header = (0).to_bytes(3, "big") + bytes([0x01]) + bytes([0x00]) + bytes([0, 0, 0, 0])
    assert parse_settings_frame(header) is None


def test_find_http2_settings_bytes_locates_frame_after_preface():
    flow = _flow_with_h2_settings([(0x0003, 100)])
    raw = find_http2_settings_bytes(flow)
    assert raw is not None
    assert raw[3] == 0x04  # frame type byte = SETTINGS


def test_extract_http2_features_preserves_param_order():
    settings = [(0x0004, 65535), (0x0003, 100), (0x0001, 4096)]
    flow = _flow_with_h2_settings(settings)

    features = extract_http2_features(flow)
    assert features is not None
    assert features["param_order"] == [0x0004, 0x0003, 0x0001]
    assert features["param_count"] == 3


def test_analyze_http2_settings_frame_names_known_params():
    settings = [(0x0003, 100), (0x0004, 65535)]
    raw = _build_settings_frame(settings)
    frame = parse_settings_frame(raw)

    result = analyze_http2_settings_frame(frame)
    assert result["param_values"]["MAX_CONCURRENT_STREAMS"] == 100
    assert result["param_values"]["INITIAL_WINDOW_SIZE"] == 65535


def test_extract_ja4h2_format():
    flow = _flow_with_h2_settings([(0x0003, 100), (0x0004, 65535)])
    ja4h2 = extract_ja4h2(flow)

    assert ja4h2 is not None
    parts = ja4h2.split("_")
    assert parts[0] == "h2"
    assert parts[1] == "02"  # 2 settings


def test_extract_ja4h2_differs_when_param_order_differs():
    # Same parameters, different order -> different fingerprint (order is a
    # deliberate signal here, unlike JA4's sorted ciphers/extensions).
    flow_a = _flow_with_h2_settings([(0x0003, 100), (0x0004, 65535)])
    flow_b = _flow_with_h2_settings([(0x0004, 65535), (0x0003, 100)])

    ja4h2_a = extract_ja4h2(flow_a)
    ja4h2_b = extract_ja4h2(flow_b)
    assert ja4h2_a != ja4h2_b


def test_extract_ja4h2_same_order_same_values_matches():
    flow_a = _flow_with_h2_settings([(0x0003, 100), (0x0004, 65535)])
    flow_b = _flow_with_h2_settings([(0x0003, 100), (0x0004, 65535)])

    assert extract_ja4h2(flow_a) == extract_ja4h2(flow_b)


def test_extract_ja4h2_returns_none_without_http2_preface():
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="S")
    syn.time = 1_700_000_000.0
    flows = create_flows([syn])
    flow = next(iter(flows.values()))

    assert extract_ja4h2(flow) is None
    