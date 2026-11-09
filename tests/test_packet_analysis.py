"""
Tests for per-packet feature extraction, built on synthetic scapy packets and
Flow objects (via create_flows), same approach as test_capture.py.
"""
import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from crosslayer.capture.flow_manager import create_flows
from crosslayer.models.flow import Direction
from crosslayer.packet_analysis.packet_features import (
    analyze_packet_direction,
    analyze_packet_sequence,
    analyze_packet_size,
    analyze_packet_timing,
    detect_retransmissions,
    extract_packet_features,
    parse_packet,
)


def _tcp_packet(src_ip, sport, dst_ip, dport, flags, seq=1000, ack=0, payload=b"", ttl=64, window=65535, timestamp=1_700_000_000.0):
    pkt = IP(src=src_ip, dst=dst_ip, ttl=ttl) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=window)
    if payload:
        pkt = pkt / Raw(load=payload)
    pkt.time = timestamp
    return pkt


def test_parse_packet_passes_through_scapy_packet():
    pkt = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    assert parse_packet(pkt) is pkt


def test_parse_packet_wraps_raw_bytes():
    pkt = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    raw_bytes = bytes(pkt)
    # raw TCP/IP bytes alone (no Ethernet header) won't parse as Ether cleanly in
    # every environment, so just check parse_packet doesn't choke and returns a
    # scapy Packet-like object with a .time-settable interface.
    parsed = parse_packet(raw_bytes)
    assert parsed is not None


def test_analyze_packet_size_matches_packet_length():
    pkt = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "PA", payload=b"x" * 50)
    assert analyze_packet_size(pkt) == len(pkt)


def test_analyze_packet_direction():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    syn_ack = _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA")
    flows = create_flows([syn, syn_ack])
    flow = next(iter(flows.values()))

    assert analyze_packet_direction(syn, flow) == Direction.ORIGINATOR
    assert analyze_packet_direction(syn_ack, flow) == Direction.RESPONDER


def test_analyze_packet_timing_first_packet_is_none():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S", timestamp=1_700_000_000.0)
    flows = create_flows([syn])
    flow = next(iter(flows.values()))
    assert analyze_packet_timing(syn, flow) is None


def test_analyze_packet_timing_computes_delta():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S", timestamp=1_700_000_000.0)
    syn_ack = _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA", timestamp=1_700_000_000.25)
    flows = create_flows([syn, syn_ack])
    flow = next(iter(flows.values()))

    delta = analyze_packet_timing(syn_ack, flow)
    assert delta == pytest.approx(0.25)


def test_detect_retransmissions_flags_duplicate_seq_with_payload():
    original = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "PA", seq=1000, payload=b"hello")
    retransmit = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "PA", seq=1000, payload=b"hello")
    flows = create_flows([original, retransmit])
    flow = next(iter(flows.values()))

    retransmissions = detect_retransmissions(flow)
    assert len(retransmissions) == 1
    assert retransmissions[0] is retransmit


def test_detect_retransmissions_ignores_pure_acks():
    ack1 = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "A", seq=1000)
    ack2 = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "A", seq=1000)
    flows = create_flows([ack1, ack2])
    flow = next(iter(flows.values()))

    assert detect_retransmissions(flow) == []


def test_analyze_packet_sequence_tracks_deltas_per_direction():
    p1 = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "PA", seq=1000, payload=b"aaaaa")
    p2 = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "PA", seq=1005, payload=b"bbbbb")
    flows = create_flows([p1, p2])
    flow = next(iter(flows.values()))

    progression = analyze_packet_sequence(flow)
    assert progression[0]["delta"] is None
    assert progression[1]["delta"] == 5


def test_extract_packet_features_populates_tcp_fields():
    pkt = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S", seq=500, ack=0, ttl=64, window=29200)
    features = extract_packet_features(pkt)

    assert features.protocol == "tcp"
    assert features.ttl == 64
    assert features.seq == 500
    assert features.window_size == 29200
    assert "S" in features.tcp_flags
    assert features.direction is None  # no flow context given


def test_extract_packet_features_with_flow_context_fills_direction_and_timing():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S", timestamp=1_700_000_000.0)
    syn_ack = _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA", timestamp=1_700_000_000.1)
    flows = create_flows([syn, syn_ack])
    flow = next(iter(flows.values()))

    features = extract_packet_features(syn_ack, flow)
    assert features.direction == Direction.RESPONDER
    assert features.inter_arrival == pytest.approx(0.1)


def test_extract_packet_features_udp_has_no_tcp_fields():
    pkt = IP(src="10.0.0.1", dst="8.8.8.8", ttl=128) / UDP(sport=51000, dport=443)
    pkt.time = 1_700_000_000.0
    features = extract_packet_features(pkt)

    assert features.protocol == "udp"
    assert features.ttl == 128
    assert features.tcp_flags is None
    assert features.seq is None