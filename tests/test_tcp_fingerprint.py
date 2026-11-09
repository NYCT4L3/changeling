"""
Tests for TCP/JA4T fingerprinting.

test_extract_ja4t_matches_foxio_windows11_example is a validated real-world test
vector: FoxIO's published example for Windows 11 is
JA4T=64240_2-1-3-1-1-4_1460_8 (https://github.com/FoxIO-LLC/ja4#examples).
We construct a synthetic SYN packet with exactly those TCP characteristics
(window 64240, options in order MSS-NOP-WScale-NOP-NOP-SAckOK, MSS 1460,
window scale 8) and assert our implementation reproduces the exact string.
"""
import pytest
from scapy.layers.inet import IP, TCP

from changeling.capture.flow_manager import create_flows
from changeling.fingerprinting.tcp_fingerprint import (
    analyze_syn_ack_packet,
    analyze_syn_packet,
    analyze_tcp_behavior,
    analyze_tcp_handshake,
    extract_ja4t,
    extract_tcp_features,
    extract_tcp_options,
)


def _windows11_syn():
    # Options order matches FoxIO's Windows 11 example: MSS, NOP, WScale, NOP, NOP, SAckOK
    pkt = IP(src="10.0.0.1", dst="93.184.216.34", ttl=128) / TCP(
        sport=51234, dport=443, flags="S", window=64240,
        options=[("MSS", 1460), ("NOP", None), ("WScale", 8), ("NOP", None), ("NOP", None), ("SAckOK", b"")],
    )
    pkt.time = 1_700_000_000.0
    return pkt


def _syn_ack(src_ip="93.184.216.34", src_port=443, dst_ip="10.0.0.1", dst_port=51234):
    pkt = IP(src=src_ip, dst=dst_ip, ttl=64) / TCP(
        sport=src_port, dport=dst_port, flags="SA", window=65535,
        options=[("MSS", 1460), ("SAckOK", b""), ("Timestamp", (111, 0)), ("NOP", None), ("WScale", 7)],
    )
    pkt.time = 1_700_000_000.05
    return pkt


def test_extract_ja4t_matches_foxio_windows11_example():
    syn = _windows11_syn()
    flows = create_flows([syn])
    flow = next(iter(flows.values()))

    ja4t = extract_ja4t(flow)
    assert ja4t == "64240_2-1-3-1-1-4_1460_8"


def test_extract_tcp_options_preserves_order_including_nops():
    syn = _windows11_syn()
    assert extract_tcp_options(syn) == [2, 1, 3, 1, 1, 4]


def test_analyze_syn_packet_finds_opening_syn_not_later_ack():
    syn = _windows11_syn()
    syn_ack = _syn_ack()
    ack = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="A")
    ack.time = 1_700_000_000.1

    flows = create_flows([syn, syn_ack, ack])
    flow = next(iter(flows.values()))

    found = analyze_syn_packet(flow)
    assert found is syn


def test_analyze_syn_ack_packet_finds_responder_synack():
    syn = _windows11_syn()
    syn_ack = _syn_ack()
    flows = create_flows([syn, syn_ack])
    flow = next(iter(flows.values()))

    found = analyze_syn_ack_packet(flow)
    assert found is syn_ack


def test_extract_tcp_features_pulls_all_fields():
    syn = _windows11_syn()
    flows = create_flows([syn])
    flow = next(iter(flows.values()))

    features = extract_tcp_features(flow)
    assert features["ttl"] == 128
    assert features["window_size"] == 64240
    assert features["mss"] == 1460
    assert features["window_scale"] == 8
    assert features["sack_permitted"] is True
    assert features["tcp_timestamps"] is False


def test_analyze_tcp_handshake_detects_completion():
    syn = _windows11_syn()
    syn_ack = _syn_ack()
    flows = create_flows([syn, syn_ack])
    flow = next(iter(flows.values()))

    result = analyze_tcp_handshake(flow)
    assert result["handshake_complete"] is True
    assert result["syn"]["window_size"] == 64240


def test_analyze_tcp_handshake_incomplete_without_synack():
    syn = _windows11_syn()
    flows = create_flows([syn])
    flow = next(iter(flows.values()))

    result = analyze_tcp_handshake(flow)
    assert result["handshake_complete"] is False


def test_extract_ja4t_returns_none_without_syn():
    # A flow with only a SYN-ACK (capture started mid-handshake) has no
    # originator SYN to fingerprint.
    syn_ack = _syn_ack()
    flows = create_flows([syn_ack])
    flow = next(iter(flows.values()))

    assert extract_ja4t(flow) is None


def test_analyze_tcp_behavior_includes_retransmission_count():
    syn = _windows11_syn()
    flows = create_flows([syn])
    flow = next(iter(flows.values()))

    result = analyze_tcp_behavior(flow)
    assert "retransmission_count" in result
    assert result["retransmission_count"] == 0

def test_ja4t_works_on_ipv6_flows():
    from scapy.layers.inet6 import IPv6
    from changeling.capture.flow_manager import create_flows
    syn = IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=50000, dport=443, flags="S",
                                                         options=[("MSS", 1440), ("NOP", None), ("WScale", 7)])
    syn.time = 1.0
    flow = next(iter(create_flows([syn]).values()))
    assert extract_ja4t(flow) == "8192_2-1-3_1440_7"


def test_unknown_tcp_option_kinds_are_kept_not_dropped():
    syn = IP() / TCP(flags="S", options=[("MSS", 1460), (30, b"\x00\x00"), ("UTO", 300)])
    assert extract_tcp_options(syn) == [2, 30, 28]
