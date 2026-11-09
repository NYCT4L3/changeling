"""
Section 1 — Flow construction and state tracking.

IMPORTANT: IP address must NOT be treated as device identity. Flows are the atomic
unit of analysis; multiple flows may share an IP via NAT/VPN/proxy. This module's
job is purely to group raw packets into Flow objects by the 5-tuple — it makes no
identity claims about who's behind an IP.
"""

import hashlib
from datetime import datetime, timezone
from typing import Any, Optional

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6

from crosslayer.models.flow import Direction, Flow, FlowState, Protocol


def generate_flow_id(src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: Protocol) -> str:
    """Deterministic flow ID from the connection tuple.

    Canonicalized so that packets travelling in EITHER direction of the same
    connection (client->server and server->client) hash to the same flow_id —
    the endpoint pair is sorted before hashing, not just concatenated in
    whatever order the current packet happens to be going.
    """
    endpoint_a = (src_ip, src_port)
    endpoint_b = (dst_ip, dst_port)
    canonical = tuple(sorted([endpoint_a, endpoint_b]))
    raw = f"{protocol.value}|{canonical[0][0]}:{canonical[0][1]}|{canonical[1][0]}:{canonical[1][1]}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _extract_five_tuple(packet: Any) -> Optional[tuple[str, int, str, int, Protocol]]:
    """Pull (src_ip, src_port, dst_ip, dst_port, protocol) out of a scapy packet.
    Returns None for anything that isn't IP/IPv6 + TCP/UDP (nothing to flow-ize)."""
    if IP in packet:
        src_ip, dst_ip = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        src_ip, dst_ip = packet[IPv6].src, packet[IPv6].dst
    else:
        return None

    if TCP in packet:
        return src_ip, int(packet[TCP].sport), dst_ip, int(packet[TCP].dport), Protocol.TCP
    if UDP in packet:
        return src_ip, int(packet[UDP].sport), dst_ip, int(packet[UDP].dport), Protocol.UDP
    return None


def packet_timestamp(packet: Any) -> datetime:
    """scapy packets carry a `.time` attribute (epoch seconds) once captured/read
    from a pcap; fall back to now() for synthetically constructed packets that
    haven't been through a sniffer (useful in tests). Public utility — reused by
    crosslayer/packet_analysis/packet_features.py so both modules agree on how a
    packet's timestamp is derived."""
    ts = getattr(packet, "time", None)
    if ts is None:
        return datetime.now(timezone.utc)
    return datetime.fromtimestamp(float(ts), tz=timezone.utc)


def identify_flow(packet: Any, active_flows: dict[str, Flow]) -> Optional[Flow]:
    """Determine which existing flow a packet belongs to, if any.
    Returns None if the packet doesn't match a known flow (a new flow should be
    created by create_flows) or isn't a flow-able packet (no IP/TCP/UDP layers)."""
    tuple_info = _extract_five_tuple(packet)
    if tuple_info is None:
        return None
    src_ip, src_port, dst_ip, dst_port, protocol = tuple_info
    flow_id = generate_flow_id(src_ip, src_port, dst_ip, dst_port, protocol)
    return active_flows.get(flow_id)


def track_flow_state(flow: Flow, packet: Any) -> None:
    """Update a flow's state machine as new packets arrive.

    TCP: NEW on the opening SYN; ESTABLISHED on the first packet after it
    (simplified: the SYN-ACK counts, the final handshake ACK isn't waited for);
    CLOSING after the first FIN; CLOSED once BOTH sides have sent a FIN, or
    immediately on RST (an abort needs no handshake to finish).
    UDP/QUIC: no handshake to track, so a UDP flow goes straight to ESTABLISHED on
    its first packet.
    """
    if TCP in packet:
        flags = packet[TCP].flags
        # scapy TCP flags: string-like, e.g. "S", "SA", "A", "FA", "R"
        flag_str = str(flags)
        if "R" in flag_str:
            flow.state = FlowState.CLOSED
        elif "F" in flag_str:
            tuple_info = _extract_five_tuple(packet)
            if tuple_info is not None:
                flow.fin_directions.add(flow.direction_of(tuple_info[0], tuple_info[1]))
            flow.state = FlowState.CLOSED if len(flow.fin_directions) == 2 else FlowState.CLOSING
        elif flow.state in (FlowState.CLOSING, FlowState.CLOSED):
            pass  # trailing ACKs after a FIN don't reopen the flow
        elif "S" in flag_str and "A" not in flag_str and flow.state == FlowState.NEW:
            pass  # opening SYN — stays NEW until the handshake completes
        elif flow.state == FlowState.NEW:
            flow.state = FlowState.ESTABLISHED
    elif UDP in packet:
        if flow.state == FlowState.NEW:
            flow.state = FlowState.ESTABLISHED


# Ports at or above this are ephemeral (client-side) in practice; below it,
# well-known/registered service ports. Only used to orient a flow whose
# opening handshake wasn't captured.
_EPHEMERAL_PORT_FLOOR = 1024


def _first_packet_is_from_server(packet: Any, protocol: Protocol, src_port: int, dst_port: int) -> bool:
    """Decide whether the first packet seen for a flow was sent by the SERVER,
    in which case the flow's originator must be flipped to the other side.

    - A TCP SYN-ACK is by definition the server's reply: flip.
    - A TCP SYN (no ACK) is by definition the client opening: never flip.
    - Anything else means the capture began mid-connection. Fall back to the
      port heuristic: if the sender uses a service port (<1024) and the
      receiver an ephemeral one (>=1024), the sender is the server.
    """
    if protocol is Protocol.TCP:
        flags = str(packet[TCP].flags)
        if "S" in flags:
            return "A" in flags
    return src_port < _EPHEMERAL_PORT_FLOOR <= dst_port


def create_flows(packets: list[Any]) -> dict[str, Flow]:
    """Group a list of raw packets into Flow objects, keyed by flow_id.

    Packets are processed in order; each packet is matched to an existing flow
    (identify_flow) or starts a new one. Flow-level accounting (packet/byte
    counts, direction, state) is updated as each packet is absorbed.
    """
    flows: dict[str, Flow] = {}

    for packet in packets:
        tuple_info = _extract_five_tuple(packet)
        if tuple_info is None:
            continue  # not a flow-able packet (e.g. ARP, ICMP) — out of scope here

        src_ip, src_port, dst_ip, dst_port, protocol = tuple_info
        flow_id = generate_flow_id(src_ip, src_port, dst_ip, dst_port, protocol)
        timestamp = packet_timestamp(packet)
        packet_length = len(packet)

        flow = flows.get(flow_id)
        if flow is None:
            # The originator is the CLIENT side. Usually that's whoever sent the
            # first packet, but not if the capture began mid-connection.
            client_ip, client_port, server_ip, server_port = src_ip, src_port, dst_ip, dst_port
            if _first_packet_is_from_server(packet, protocol, src_port, dst_port):
                client_ip, client_port, server_ip, server_port = dst_ip, dst_port, src_ip, src_port
            flow = Flow(
                flow_id=flow_id,
                protocol=protocol,
                src_ip=client_ip,
                src_port=client_port,
                dst_ip=server_ip,
                dst_port=server_port,
                first_seen=timestamp,
                last_seen=timestamp,
            )
            flows[flow_id] = flow

        direction = flow.direction_of(src_ip, src_port)
        flow.add_packet(packet, timestamp, direction, packet_length)
        track_flow_state(flow, packet)

    return flows
