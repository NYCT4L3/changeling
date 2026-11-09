"""
Section 2 — Packet-Level Analysis.
Extracts per-packet characteristics before higher-level fingerprinting runs.
"""

from typing import Any, Optional

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from changeling.capture.flow_manager import packet_timestamp
from changeling.fingerprinting.packet_utils import tcp_payload
from changeling.models.flow import Direction, Flow
from changeling.models.packet import PacketFeatures


def parse_packet(raw_packet: Any) -> Any:
    """Normalize input into a scapy Packet. Accepts either raw bytes (e.g. straight
    off a socket) or an already-parsed scapy Packet (e.g. from load_pcap/AsyncSniffer),
    and returns a scapy Packet either way — everything else in this module works
    against the scapy layer API rather than raw bytes."""
    if isinstance(raw_packet, (bytes, bytearray)):
        return Ether(raw_packet)
    return raw_packet


def _src_ip_port(packet: Any) -> tuple[Optional[str], Optional[int]]:
    src_ip = None
    if IP in packet:
        src_ip = packet[IP].src
    elif IPv6 in packet:
        src_ip = packet[IPv6].src

    src_port = None
    if TCP in packet:
        src_port = int(packet[TCP].sport)
    elif UDP in packet:
        src_port = int(packet[UDP].sport)

    return src_ip, src_port


def analyze_packet_size(packet: Any) -> int:
    return len(packet)


def analyze_packet_direction(packet: Any, flow: Flow) -> Optional[Direction]:
    src_ip, src_port = _src_ip_port(packet)
    if src_ip is None or src_port is None:
        return None
    return flow.direction_of(src_ip, src_port)


def analyze_packet_timing(packet: Any, flow: Flow) -> Optional[float]:
    """Inter-arrival time (seconds) relative to the packet immediately before this
    one in the flow's packet list, regardless of direction. Returns None for the
    flow's first packet (nothing to compare against) or if `packet` isn't found in
    `flow.packets` (identity match — the same object appended by create_flows)."""
    idx = None
    for i, p in enumerate(flow.packets):
        if p is packet:
            idx = i
            break
    if idx is None or idx == 0:
        return None

    prev_packet = flow.packets[idx - 1]
    return packet_timestamp(packet).timestamp() - packet_timestamp(prev_packet).timestamp()


def detect_retransmissions(flow: Flow) -> list[Any]:
    """A TCP packet carrying payload whose sequence number, in the same direction,
    was already seen earlier in the flow is a retransmission. Pure ACKs (zero
    payload) are excluded — re-sent ACKs with no new data aren't retransmissions
    in the sense that matters for fingerprinting/behavior scoring."""
    if flow.protocol.value != "tcp":
        return []

    seen_seqs: dict[Direction, set[int]] = {Direction.ORIGINATOR: set(), Direction.RESPONDER: set()}
    retransmissions: list[Any] = []

    for packet in flow.packets:
        if TCP not in packet:
            continue
        src_ip, src_port = _src_ip_port(packet)
        if src_ip is None or src_port is None:
            continue
        direction = flow.direction_of(src_ip, src_port)

        payload_len = len(tcp_payload(packet))
        if payload_len == 0:
            continue

        seq = int(packet[TCP].seq)
        if seq in seen_seqs[direction]:
            retransmissions.append(packet)
        else:
            seen_seqs[direction].add(seq)

    return retransmissions


def analyze_packet_sequence(flow: Flow) -> list[dict]:
    """Sequence-number progression per direction, as an ordered list of
    {direction, seq, delta} entries. `delta` is None for each direction's first
    packet. Useful downstream for spotting non-monotonic/out-of-order behavior
    that's part of a TCP stack's fingerprint."""
    if flow.protocol.value != "tcp":
        return []

    progression: list[dict] = []
    last_seq: dict[Direction, Optional[int]] = {Direction.ORIGINATOR: None, Direction.RESPONDER: None}

    for packet in flow.packets:
        if TCP not in packet:
            continue
        src_ip, src_port = _src_ip_port(packet)
        if src_ip is None or src_port is None:
            continue
        direction = flow.direction_of(src_ip, src_port)

        seq = int(packet[TCP].seq)
        prev = last_seq[direction]
        delta = None if prev is None else seq - prev
        progression.append({"direction": direction, "seq": seq, "delta": delta})
        last_seq[direction] = seq

    return progression


def extract_packet_features(packet: Any, flow: Optional[Flow] = None) -> PacketFeatures:
    """Pull size, direction, timing, flags, seq/ack, TTL, window size into one
    PacketFeatures record. `flow` is optional — direction and inter-arrival time
    are only computable with flow context; TTL/flags/seq/ack/window/size are
    intrinsic to the packet itself and are always populated."""
    timestamp = packet_timestamp(packet)
    size = analyze_packet_size(packet)

    ttl: Optional[int] = None
    if IP in packet:
        ttl = int(packet[IP].ttl)
    elif IPv6 in packet:
        ttl = int(packet[IPv6].hlim)

    protocol = "tcp" if TCP in packet else ("udp" if UDP in packet else "other")

    tcp_flags: Optional[str] = None
    seq: Optional[int] = None
    ack: Optional[int] = None
    window_size: Optional[int] = None
    if TCP in packet:
        tcp_flags = str(packet[TCP].flags)
        seq = int(packet[TCP].seq)
        ack = int(packet[TCP].ack)
        window_size = int(packet[TCP].window)

    direction = None
    inter_arrival = None
    if flow is not None:
        direction = analyze_packet_direction(packet, flow)
        inter_arrival = analyze_packet_timing(packet, flow)

    return PacketFeatures(
        timestamp=timestamp,
        protocol=protocol,
        size=size,
        direction=direction,
        inter_arrival=inter_arrival,
        ttl=ttl,
        tcp_flags=tcp_flags,
        seq=seq,
        ack=ack,
        window_size=window_size,
    )
