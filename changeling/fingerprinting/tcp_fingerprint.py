"""
Section 3 — TCP / Network Stack Analysis (JA4T).
Identifies OS/network-stack characteristics from TCP handshake behavior.

JA4T format: WindowSize_Options_MSS_WindowScale
  e.g. "64240_2-1-3-1-1-4_1460_8" (Windows 11, from FoxIO's published examples:
  https://github.com/FoxIO-LLC/ja4#examples)

  - WindowSize: the SYN packet's TCP window size
  - Options: the TCP option KIND NUMBERS, in the exact order they appear in the
    packet, joined by "-". NOPs are kept, and so is EVERY End-of-Option-List
    padding byte: macOS ends its options with two zero bytes, which FoxIO
    renders as "...-4-0-0". scapy collapses that padding into one EOL entry,
    so the kinds are read from the raw option bytes instead.
  - MSS: Maximum Segment Size option value, or "0" if not present
  - WindowScale: Window Scale option value, or "00" if not present OR zero

Confirmed against FoxIO's reference implementation outputs over its sample
pcaps (tests/test_foxio_vectors.py), including the EOL padding and the "00"
rendering of a window scale of 0 (Windows XP-era stacks send WS=0).
"""

from typing import Any, Optional

from scapy.layers.inet import TCP, TCPOptions

from changeling.fingerprinting.packet_utils import packet_src_ip, packet_ttl, reference_lookup

from changeling.models.flow import Direction, Flow

# Standard IANA-registered TCP option kind numbers for the options scapy commonly
# parses by name. https://www.iana.org/assignments/tcp-parameters/
TCP_OPTION_KIND = {
    "EOL": 0,
    "NOP": 1,
    "MSS": 2,
    "WScale": 3,
    "SAckOK": 4,
    "SAck": 5,
    "Timestamp": 8,
    "TFO": 34,
}

# scapy's own name -> kind table, as a fallback for named options not listed
# above (AltChkSum, MD5, UTO, AO, ...).
_SCAPY_OPTION_KIND: dict[str, int] = TCPOptions[1]


def _find_packet(flow: Flow, direction: Direction, want_syn: bool, want_ack: bool) -> Optional[Any]:
    """Find the first packet in `flow` matching the given direction and SYN/ACK
    flag combination. want_ack=False means "ACK must NOT be set" (i.e. the
    opening SYN, not a later ACK)."""
    for packet in flow.packets:
        if TCP not in packet:
            continue
        src_ip = packet_src_ip(packet)
        src_port = int(packet[TCP].sport)
        if src_ip is None:
            continue
        if flow.direction_of(src_ip, src_port) != direction:
            continue

        flags = str(packet[TCP].flags)
        has_syn = "S" in flags
        has_ack = "A" in flags
        if has_syn == want_syn and has_ack == want_ack:
            return packet
    return None


def analyze_syn_packet(flow: Flow) -> Optional[Any]:
    """Return the flow's opening SYN packet (originator side, SYN set, ACK not
    set), or None if the flow has no such packet (e.g. capture started mid-stream)."""
    return _find_packet(flow, Direction.ORIGINATOR, want_syn=True, want_ack=False)


def analyze_syn_ack_packet(flow: Flow) -> Optional[Any]:
    """Return the flow's SYN-ACK packet (responder side, SYN+ACK both set)."""
    return _find_packet(flow, Direction.RESPONDER, want_syn=True, want_ack=True)


def _raw_tcp_options(packet: Any) -> Optional[bytes]:
    if TCP not in packet:
        return None
    header = bytes(packet[TCP])
    data_offset = (header[12] >> 4) * 4 if len(header) >= 13 else 0
    if data_offset < 20 or data_offset > len(header):
        return None
    return header[20:data_offset]


def parse_raw_tcp_options(options: bytes) -> list[tuple[int, bytes]]:
    """(kind, value) for every option in the raw TCP options area, in wire
    order. EOL (0) and NOP (1) are single bytes; every EOL padding byte is
    its own entry, matching FoxIO. Stops at a truncated / malformed option."""
    out: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(options):
        kind = options[pos]
        if kind in (0, 1):
            out.append((kind, b""))
            pos += 1
            continue
        if pos + 1 >= len(options):
            break
        length = options[pos + 1]
        if length < 2 or pos + length > len(options):
            break
        out.append((kind, options[pos + 2:pos + length]))
        pos += length
    return out


def extract_tcp_options(packet: Any) -> list[int]:
    """Return the packet's TCP options as a list of kind numbers, in the exact
    order they appear (NOPs and EOL padding included, not deduplicated) —
    this ordering is what JA4T's options field is built from. Read from the
    raw bytes; scapy's parsed list is only a fallback (hand-built packets
    whose raw form can't be produced)."""
    if TCP not in packet:
        return []
    raw = _raw_tcp_options(packet)
    if raw is not None:
        return [kind for kind, _ in parse_raw_tcp_options(raw)]
    kinds: list[int] = []
    for option in packet[TCP].options:
        name = option[0]
        if isinstance(name, int):
            # scapy reports options it has no name for as (kind_number, raw_bytes)
            # -- the kind is right there, and an unusual option is exactly the
            # kind of stack quirk JA4T should capture, not drop.
            kinds.append(name)
            continue
        kind = TCP_OPTION_KIND.get(name, _SCAPY_OPTION_KIND.get(name))
        if kind is None:
            continue  # a name neither table knows -- can't map it to a kind number
        kinds.append(kind)
    return kinds


def extract_tcp_features(flow: Flow) -> dict:
    """Pull TTL, window size, MSS, window scale, SACK support, TCP timestamps,
    and raw option ordering from the flow's SYN packet."""
    syn = analyze_syn_packet(flow)
    if syn is None:
        return {}

    tcp_layer = syn[TCP]
    options = dict(tcp_layer.options)  # name -> value, last-write-wins for duplicates

    return {
        "ttl": packet_ttl(syn),
        "window_size": int(tcp_layer.window),
        "mss": options.get("MSS"),
        "window_scale": options.get("WScale"),
        "sack_permitted": "SAckOK" in options,
        "tcp_timestamps": "Timestamp" in options,
        "option_order": extract_tcp_options(syn),
        "flags": str(tcp_layer.flags),
    }


def analyze_tcp_handshake(flow: Flow) -> dict:
    """Combine SYN and SYN-ACK characteristics for the flow's handshake."""
    syn = analyze_syn_packet(flow)
    syn_ack = analyze_syn_ack_packet(flow)
    return {
        "syn": extract_tcp_features(flow) if syn is not None else None,
        "syn_ack_seen": syn_ack is not None,
        "handshake_complete": syn is not None and syn_ack is not None,
    }


def analyze_tcp_behavior(flow: Flow) -> dict:
    """Connection establishment behavior + packet size/retransmission patterns.
    Delegates to packet_analysis for the per-packet-level detail rather than
    re-implementing sequence/retransmission tracking here."""
    from changeling.packet_analysis.packet_features import analyze_packet_sequence, detect_retransmissions

    return {
        "handshake": analyze_tcp_handshake(flow),
        "retransmission_count": len(detect_retransmissions(flow)),
        "sequence_progression": analyze_packet_sequence(flow),
    }


def extract_ja4t(flow: Flow) -> Optional[str]:
    """Compute the JA4T core fingerprint string from the flow's SYN packet.
    Returns None if the flow has no SYN packet (e.g. UDP/QUIC flow, or a TCP
    flow captured mid-stream without the opening handshake)."""
    features = extract_tcp_features(flow)
    if not features:
        return None

    window_size = features["window_size"]
    options_str = "-".join(str(k) for k in features["option_order"])
    mss = features["mss"] if features["mss"] is not None else 0
    # FoxIO renders an absent window scale AND a window scale of 0 as "00".
    window_scale = features["window_scale"] if features["window_scale"] else "00"

    return f"{window_size}_{options_str}_{mss}_{window_scale}"


def lookup_tcp_identity(ja4t: str, reference_table) -> Optional[dict]:
    """Match a JA4T value against the reference table.

    This function belongs to the OPTIONAL enrichment path per
    the architecture boundary in docs/architecture.md — it is never called from
    the core detection path (changeling/detection/consistency.py, scoring.py,
    spoofing_detector.py), only from changeling/detection/reference_enrichment.py.
    """
    return reference_lookup(reference_table, "ja4t", ja4t)