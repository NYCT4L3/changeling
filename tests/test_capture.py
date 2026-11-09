"""
Tests for flow construction. Uses scapy-crafted synthetic packets (no live
capture/pcap needed) to verify 5-tuple grouping, bidirectional flow_id
consistency, and basic TCP state tracking.
"""
import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from crosslayer.capture.flow_manager import create_flows, generate_flow_id, identify_flow, track_flow_state
from crosslayer.models.flow import Direction, FlowState, Protocol


def _tcp_packet(src_ip, sport, dst_ip, dport, flags, payload=b""):
    pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags=flags)
    if payload:
        pkt = pkt / Raw(load=payload)
    pkt.time = 1_700_000_000.0
    return pkt


def test_generate_flow_id_is_bidirectionally_consistent():
    forward = generate_flow_id("10.0.0.1", 51234, "93.184.216.34", 443, Protocol.TCP)
    reverse = generate_flow_id("93.184.216.34", 443, "10.0.0.1", 51234, Protocol.TCP)
    assert forward == reverse


def test_generate_flow_id_differs_for_different_ports():
    a = generate_flow_id("10.0.0.1", 51234, "93.184.216.34", 443, Protocol.TCP)
    b = generate_flow_id("10.0.0.1", 51235, "93.184.216.34", 443, Protocol.TCP)
    assert a != b


def test_create_flows_groups_bidirectional_packets_into_one_flow():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    syn_ack = _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA")
    ack = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "A")

    flows = create_flows([syn, syn_ack, ack])

    assert len(flows) == 1
    flow = next(iter(flows.values()))
    assert flow.packet_count == 3
    # originator = whoever sent the FIRST packet (the client's SYN)
    assert flow.originator_packet_count == 2   # SYN + final ACK
    assert flow.responder_packet_count == 1    # SYN-ACK


def test_create_flows_separates_different_connections():
    conn1 = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    conn2 = _tcp_packet("10.0.0.2", 60000, "93.184.216.34", 443, "S")  # different src IP
    conn3 = _tcp_packet("10.0.0.1", 51235, "93.184.216.34", 443, "S")  # different src port

    flows = create_flows([conn1, conn2, conn3])
    assert len(flows) == 3


def test_shared_ip_does_not_collapse_flows():
    # Same source IP (simulating NAT/shared IP), different ports -> must stay separate.
    # This is the structural test for the "same IP != same device" design rule.
    user_a = _tcp_packet("203.0.113.5", 40001, "93.184.216.34", 443, "S")
    user_b = _tcp_packet("203.0.113.5", 40002, "93.184.216.34", 443, "S")

    flows = create_flows([user_a, user_b])
    assert len(flows) == 2


def test_identify_flow_matches_existing_flow():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    flows = create_flows([syn])

    reply = _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA")
    matched = identify_flow(reply, flows)
    assert matched is not None
    assert matched.flow_id == next(iter(flows.values())).flow_id


def test_identify_flow_returns_none_for_unrelated_packet():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    flows = create_flows([syn])

    unrelated = _tcp_packet("172.16.0.9", 12345, "8.8.8.8", 53, "S")
    assert identify_flow(unrelated, flows) is None


def test_track_flow_state_transitions_new_to_established():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    flows = create_flows([syn])
    flow = next(iter(flows.values()))
    assert flow.state == FlowState.NEW

    syn_ack = _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA")
    flows = create_flows([syn, syn_ack])
    flow = next(iter(flows.values()))
    assert flow.state == FlowState.ESTABLISHED


def test_track_flow_state_transitions_to_closing_on_fin():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    syn_ack = _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA")
    fin = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "FA")

    flows = create_flows([syn, syn_ack, fin])
    flow = next(iter(flows.values()))
    assert flow.state == FlowState.CLOSING


def test_udp_flow_goes_straight_to_established():
    pkt = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=51000, dport=443)
    pkt.time = 1_700_000_000.0

    flows = create_flows([pkt])
    flow = next(iter(flows.values()))
    assert flow.protocol == Protocol.UDP
    assert flow.state == FlowState.ESTABLISHED


def test_direction_of_identifies_originator_vs_responder():
    syn = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    flows = create_flows([syn])
    flow = next(iter(flows.values()))

    assert flow.direction_of("10.0.0.1", 51234) == Direction.ORIGINATOR
    assert flow.direction_of("93.184.216.34", 443) == Direction.RESPONDER


def test_byte_count_matches_packet_lengths():
    payload = b"x" * 100
    pkt = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "PA", payload=payload)
    flows = create_flows([pkt])
    flow = next(iter(flows.values()))
    assert flow.byte_count == len(pkt)


# --- traffic_capture.py: pcap round-trip + filtering (live capture needs a real
# interface/root, so it's not exercised here — load_pcap/save_pcap prove the
# capture layer works without requiring privileged access in CI/sandboxes) ---

from crosslayer.capture.traffic_capture import filter_packets, load_pcap, save_pcap


def test_save_and_load_pcap_round_trip(tmp_path):
    pkt1 = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    pkt2 = _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA")
    pcap_path = str(tmp_path / "test.pcap")

    save_pcap([pkt1, pkt2], pcap_path)
    loaded = load_pcap(pcap_path)

    assert len(loaded) == 2
    assert loaded[0][TCP].sport == 51234
    assert loaded[1][TCP].sport == 443


def test_filter_packets_with_predicate():
    pkt1 = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    pkt2 = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 80, "S")

    filtered = filter_packets([pkt1, pkt2], predicate=lambda p: p[TCP].dport == 443)
    assert len(filtered) == 1
    assert filtered[0][TCP].dport == 443


def test_filter_packets_no_filter_returns_all():
    pkt1 = _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S")
    assert filter_packets([pkt1]) == [pkt1]

def test_flow_closes_after_fin_from_both_sides():
    pkts = [_tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S"),
            _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA"),
            _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "FA"),
            _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "FA"),
            _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "A")]
    assert next(iter(create_flows(pkts).values())).state == FlowState.CLOSED


def test_rst_closes_flow_immediately():
    pkts = [_tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "S"),
            _tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "R")]
    assert next(iter(create_flows(pkts).values())).state == FlowState.CLOSED


def test_mid_stream_capture_still_treats_client_as_originator():
    # capture starts with the server's data packet, no handshake seen
    pkts = [_tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "PA"),
            _tcp_packet("10.0.0.1", 51234, "93.184.216.34", 443, "A")]
    flow = next(iter(create_flows(pkts).values()))
    assert (flow.src_ip, flow.src_port) == ("10.0.0.1", 51234)
    assert flow.originator_packet_count == 1 and flow.responder_packet_count == 1


def test_syn_ack_first_still_treats_client_as_originator():
    pkts = [_tcp_packet("93.184.216.34", 443, "10.0.0.1", 51234, "SA")]
    flow = next(iter(create_flows(pkts).values()))
    assert (flow.src_ip, flow.dst_port) == ("10.0.0.1", 443)
