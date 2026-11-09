"""
Per-packet feature model — the output of crosslayer/packet_analysis/packet_features.py.

Fields match Section 2's parameter list exactly: Packet Size, Packet Direction,
Inter-arrival Time, TCP Flags, Sequence Number, Acknowledgment Number, TTL,
Window Size, Protocol, Timestamp.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from crosslayer.models.flow import Direction


@dataclass
class PacketFeatures:
    timestamp: datetime
    protocol: str                      # "tcp" | "udp"
    size: int

    direction: Optional[Direction] = None
    inter_arrival: Optional[float] = None  # seconds since the previous packet in the flow

    ttl: Optional[int] = None

    # TCP-only fields — None for UDP/QUIC packets
    tcp_flags: Optional[str] = None
    seq: Optional[int] = None
    ack: Optional[int] = None
    window_size: Optional[int] = None