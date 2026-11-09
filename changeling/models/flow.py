"""
Core data model for a network flow — the central object passed between all analysis modules.

Design rule: a flow is identified by its 5-tuple (protocol, src IP, src port, dst IP,
dst port), never by IP alone. Multiple flows can share an IP via NAT/VPN/proxy, and a
single client can open many flows — IP address is never treated as device identity.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Protocol(Enum):
    """Transport-layer protocol. QUIC rides on UDP and is distinguished from plain
    UDP traffic later, by changeling/fingerprinting/quic_fingerprint.py:detect_quic() —
    at the flow-generation stage we only know the transport protocol."""
    TCP = "tcp"
    UDP = "udp"


class Direction(Enum):
    """Which side of the flow sent a given packet, relative to whoever sent the
    first packet observed for this flow (the "originator")."""
    ORIGINATOR = "originator"   # the side that opened the flow (typically the client)
    RESPONDER = "responder"     # the other side (typically the server)


class FlowState(Enum):
    """Lightweight TCP-aware state machine. UDP/QUIC flows go straight to
    ESTABLISHED since there's no handshake to track at this layer."""
    NEW = "new"                  # first packet seen, handshake not yet complete (TCP SYN)
    ESTABLISHED = "established"  # handshake complete (TCP) or first packet seen (UDP)
    CLOSING = "closing"          # FIN or RST seen, flow winding down
    CLOSED = "closed"            # flow fully torn down
    TIMED_OUT = "timed_out"      # no packets seen within the configured flow timeout


@dataclass
class Flow:
    """
    One network flow: the atomic unit of analysis for every module downstream.

    `packets` holds the raw captured packet objects (e.g. scapy packets) in arrival
    order, so downstream modules (packet_analysis, fingerprinting) can re-derive
    whatever per-packet detail they need without this class needing to know about
    TLS/HTTP/TCP option parsing itself. This class only tracks flow-level identity,
    timing, and byte/packet accounting.
    """

    flow_id: str
    protocol: Protocol
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    first_seen: datetime
    last_seen: datetime
    state: FlowState = FlowState.NEW

    packets: list[Any] = field(default_factory=list)

    originator_packet_count: int = 0
    originator_byte_count: int = 0
    responder_packet_count: int = 0
    responder_byte_count: int = 0

    # Which sides have sent a FIN -- CLOSED once both have (see
    # capture/flow_manager.track_flow_state).
    fin_directions: set[Direction] = field(default_factory=set)

    def add_packet(self, packet: Any, timestamp: datetime, direction: Direction, packet_length: int) -> None:
        """Record a packet as belonging to this flow and update flow-level accounting.
        Called by capture/flow_manager.py once a packet has been matched to this flow."""
        self.packets.append(packet)
        self.last_seen = timestamp

        if direction is Direction.ORIGINATOR:
            self.originator_packet_count += 1
            self.originator_byte_count += packet_length
        else:
            self.responder_packet_count += 1
            self.responder_byte_count += packet_length

    @property
    def packet_count(self) -> int:
        return self.originator_packet_count + self.responder_packet_count

    @property
    def byte_count(self) -> int:
        return self.originator_byte_count + self.responder_byte_count

    @property
    def duration_seconds(self) -> float:
        return (self.last_seen - self.first_seen).total_seconds()

    def direction_of(self, src_ip: str, src_port: int) -> Direction:
        """Given a packet's source IP/port, determine whether it's the flow's
        originator or responder side. Used by flow_manager when appending packets."""
        if src_ip == self.src_ip and src_port == self.src_port:
            return Direction.ORIGINATOR
        return Direction.RESPONDER

    def __repr__(self) -> str:
        return (
            f"Flow(id={self.flow_id[:8]}…, {self.protocol.value.upper()} "
            f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port}, "
            f"state={self.state.value}, packets={self.packet_count}, "
            f"bytes={self.byte_count})"
        )