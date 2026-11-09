"""Tests for crosslayer/fingerprinting/cross_layer.py."""

from scapy.layers.inet import IP, TCP

from crosslayer.capture.flow_manager import create_flows
from crosslayer.fingerprinting.cross_layer import extract_all_fingerprints


def _tcp(src, sport, dst, dport, flags, t):
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags,
                                     options=[("MSS", 1460), ("NOP", None), ("WScale", 8)])
    pkt.time = t
    return pkt


def test_extract_all_fingerprints():
    flows = create_flows([_tcp("10.0.0.1", 50000, "10.0.0.2", 443, "S", 1.0),
                          _tcp("10.0.0.2", 443, "10.0.0.1", 50000, "SA", 1.1)])
    result = extract_all_fingerprints(next(iter(flows.values())))
    # handshake only: JA4T is computable, nothing else was observed
    assert set(result) == {"ja4t"}
    assert result["ja4t"].startswith("8192_2-1-3_1460_8")
