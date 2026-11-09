"""
TCP stream reassembly -- one contiguous byte stream per flow direction.

Every handshake parser used to look at ONE TCP segment at a time, so anything
split across segments (large ClientHellos with post-quantum key shares,
certificate chains, TLS records carrying HTTP) was invisible. This module
orders a direction's segments by sequence number and stitches their payloads
together, which is what TLS-record walking and decryption need.

Rules:
  - Sequence numbers are taken relative to the direction's SYN (ISN + 1) when
    one was captured, else to the lowest-sequence data segment. Arithmetic is
    modulo 2**32, so a wrapping sequence space is handled.
  - Out-of-order segments are placed by sequence number; retransmitted /
    overlapping segments contribute only their NEW bytes.
  - A gap (a lost or uncaptured segment) never glues bytes from both sides of
    the hole together. `data` is the contiguous run from the start of the
    stream -- what handshake parsing reads -- and `complete=False` reports
    that a hole exists. Everything after holes is kept in `runs`, a list of
    (offset, bytes) contiguous pieces in stream order, so consumers that can
    re-synchronise (TLS record walking + decryption) can still use the bytes
    after a hole instead of losing the rest of the connection.

No protocol knowledge lives here -- it's pure byte bookkeeping.
"""

from dataclasses import dataclass
from scapy.layers.inet import TCP

from crosslayer.fingerprinting.packet_utils import packet_src_ip, tcp_payload
from crosslayer.models.flow import Direction, Flow

_SEQ_MOD = 1 << 32
_HALF = 1 << 31


@dataclass(frozen=True)
class TCPStream:
    data: bytes          # contiguous bytes from the stream start (== runs[0] data)
    complete: bool       # False if a sequence gap split the stream
    segment_count: int   # data-carrying segments seen in this direction
    runs: tuple = ()     # ((offset, bytes), ...) every contiguous piece, in order

    @property
    def gap_count(self) -> int:
        return max(0, len(self.runs) - 1)


def _relative(seq: int, base: int) -> int:
    """Signed distance of `seq` from `base` in 32-bit sequence space."""
    return ((seq - base + _HALF) % _SEQ_MOD) - _HALF


def reassemble_stream(flow: Flow, direction: Direction) -> TCPStream:
    """Reassemble the TCP payload bytes sent in `direction` of `flow`."""
    cache_key = (direction, len(flow.packets))
    cache = flow.__dict__.setdefault("_tcp_stream_cache", {})
    if cache_key in cache:
        return cache[cache_key]

    syn_seq = None
    segments: list[tuple[int, bytes]] = []
    for packet in flow.packets:
        if TCP not in packet:
            continue
        src_ip = packet_src_ip(packet)
        if src_ip is None or flow.direction_of(src_ip, int(packet[TCP].sport)) != direction:
            continue
        tcp = packet[TCP]
        if "S" in str(tcp.flags) and syn_seq is None:
            syn_seq = int(tcp.seq)
        payload = tcp_payload(packet)
        if payload:
            segments.append((int(tcp.seq), payload))

    if not segments:
        result = TCPStream(b"", True, 0, ())
        cache[cache_key] = result
        return result

    base = (syn_seq + 1) % _SEQ_MOD if syn_seq is not None else segments[0][0]
    placed = sorted(((_relative(seq, base), payload) for seq, payload in segments), key=lambda item: item[0])

    runs: list[tuple[int, bytearray]] = []
    next_offset = placed[0][0]
    for offset, payload in placed:
        if not runs or offset > next_offset:
            runs.append((offset, bytearray()))   # first segment, or a hole before this one
            next_offset = offset
        new_from = next_offset - offset
        if new_from < len(payload):
            runs[-1][1].extend(payload[new_from:])
            next_offset = offset + len(payload)

    frozen = tuple((offset, bytes(data)) for offset, data in runs)
    result = TCPStream(frozen[0][1], len(frozen) == 1, len(segments), frozen)
    cache[cache_key] = result
    return result


def direction_payloads(flow: Flow, direction: Direction) -> list[bytes]:
    """Each non-empty TCP payload sent in `direction`, in capture order --
    the per-segment view, used as a fallback when a stream can't be
    reassembled (e.g. hand-built packets without real sequence numbers)."""
    payloads: list[bytes] = []
    for packet in flow.packets:
        if TCP not in packet:
            continue
        src_ip = packet_src_ip(packet)
        if src_ip is None or flow.direction_of(src_ip, int(packet[TCP].sport)) != direction:
            continue
        payload = tcp_payload(packet)
        if payload:
            payloads.append(payload)
    return payloads


def originator_stream(flow: Flow) -> TCPStream:
    return reassemble_stream(flow, Direction.ORIGINATOR)


def responder_stream(flow: Flow) -> TCPStream:
    return reassemble_stream(flow, Direction.RESPONDER)

