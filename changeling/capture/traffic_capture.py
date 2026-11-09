"""
Section 1 — Traffic Capture & Flow Management.
Captures raw network traffic (live or from pcap) for downstream flow construction.
"""

import os
from typing import Any, Callable, Optional

from scapy.all import AsyncSniffer, defragment, rdpcap, wrpcap
from scapy.utils import PcapReader
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment


class LiveCapture:
    """Wraps scapy's AsyncSniffer so start/stop are explicit calls rather than a
    blocking function — the pipeline needs to be able to stop a capture from
    outside the capturing thread (e.g. on a flow-timeout tick or user interrupt)."""

    def __init__(self) -> None:
        self._sniffer: Optional[AsyncSniffer] = None

    def start(self, interface: Optional[str], filter_expr: Optional[str], on_packet: Callable[[Any], None]) -> None:
        """Start a live capture on the given interface. `on_packet` is called for
        every captured packet — the pipeline wires this to incremental flow
        construction rather than buffering the whole capture in memory."""
        self._sniffer = AsyncSniffer(iface=interface, filter=filter_expr, prn=on_packet, store=False)
        self._sniffer.start()

    def stop(self) -> list[Any]:
        """Stop an active live capture session. Returns any packets scapy buffered
        internally (empty if `store=False` was used, which is the default here)."""
        if self._sniffer is None:
            return []
        results = self._sniffer.stop()
        self._sniffer = None
        return results or []


def capture_live_traffic(interface: Optional[str], filter_expr: Optional[str], on_packet: Callable[[Any], None]) -> LiveCapture:
    """Start a live capture on the given interface. Returns a LiveCapture handle —
    call .stop() on it to end the capture (see stop_capture() below for the
    pipeline-facing wrapper). Requires elevated privileges (CAP_NET_RAW / root) on
    most platforms; scapy raises PermissionError if it can't open the interface."""
    capture = LiveCapture()
    capture.start(interface, filter_expr, on_packet)
    return capture


def load_pcap(file_path: str) -> list[Any]:
    """Load packets from an existing pcap file, reassembling IPv4 and IPv6
    fragments.

    Without reassembly, every non-first fragment has no TCP/UDP header and is
    dropped by flow construction, and the first fragment carries a truncated
    payload. IPv4 uses scapy's defragment(); IPv6 uses defragment_ipv6()
    below, because scapy's defragment6() mis-assembles out-of-order
    fragments and silently returns a truncated packet when one is missing."""
    PcapReader(file_path).close()     # not a capture at all → raise, as rdpcap did (analyze/import report it)
    return prepare_packets(read_packets_tolerant(file_path))


_PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d")
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


def complete_records(file_path: str) -> Optional[tuple[int, bool]]:
    """(complete packet records, trailing partial bytes?) of an uncompressed
    pcap/pcapng file, by walking the record headers (pcap: the 16-byte record
    header's captured length; pcapng: each block's total length; packet
    blocks = PB/SPB/EPB). None when the format isn't recognised. Needed
    because scapy hands back a cut-off last record as a short packet."""
    import struct
    try:
        with open(file_path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    count = 0
    if data[:4] in _PCAP_MAGICS and len(data) >= 24:
        endian = "<" if data[0] in (0xD4, 0x4D) else ">"
        offset = 24
        while offset + 16 <= len(data):
            end = offset + 16 + struct.unpack(endian + "I", data[offset + 8:offset + 12])[0]
            if end > len(data):
                break
            offset, count = end, count + 1
        return count, offset < len(data)
    if data[:4] == _PCAPNG_SHB:
        offset, endian = 0, "<"
        while offset + 12 <= len(data):
            if data[offset:offset + 4] == _PCAPNG_SHB:                  # each SHB sets the byte order
                endian = "<" if data[offset + 8:offset + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            block_type, length = struct.unpack(endian + "II", data[offset:offset + 8])
            if length < 12 or offset + length > len(data):
                break
            count += block_type in (2, 3, 6)
            offset += length
        return count, offset < len(data)
    return None


def read_packets_with_problem(file_path: str) -> tuple[list[Any], Optional[str]]:
    """Read every packet of a pcap/pcapng file that can be read, and say why it
    stopped early if it did (None = read to the end).

    A file cut off mid-record (a live ring file after a kill, or on Windows
    where the writer can't be signalled cleanly) is not an error: the packets
    before the cut are kept, a cut-off last record is dropped (see
    complete_records), and the reason is returned for a warning."""
    packets: list[Any] = []
    try:
        reader = PcapReader(file_path)
    except Exception as exc:  # noqa: BLE001 - not a capture file at all
        return packets, f"not a readable capture ({exc})"
    problem = None
    try:
        for packet in reader:
            packets.append(packet)
    except Exception as exc:  # noqa: BLE001 - keep what was read
        problem = f"stopped after {len(packets)} packets ({exc})"
    finally:
        try:
            reader.close()
        except Exception:  # noqa: BLE001
            pass
    walked = complete_records(file_path)
    if walked is not None:
        complete, trailing = walked
        if complete < len(packets) or trailing:
            packets = packets[:complete]
            problem = problem or f"truncated after {complete} complete packets"
    return packets, problem


def read_packets_tolerant(file_path: str) -> list[Any]:
    """read_packets_with_problem without the reason: every readable packet."""
    return read_packets_with_problem(file_path)[0]


def prepare_packets(packets: list[Any]) -> list[Any]:
    """IPv4 then IPv6 fragment reassembly (see load_pcap)."""
    return defragment_ipv6(list(defragment(packets)))


def _ipv6_fragment_key(packet: Any) -> Optional[tuple]:
    if IPv6ExtHdrFragment not in packet or IPv6 not in packet:
        return None
    return (packet[IPv6].src, packet[IPv6].dst, int(packet[IPv6ExtHdrFragment].id))


def _reassemble_ipv6(fragments: list[Any]) -> Optional[Any]:
    """Rebuild one IPv6 datagram from its fragments (RFC 8200 Section 4.5),
    or None if it can't be done safely: a missing piece, no final fragment
    (M=0), or OVERLAPPING fragments -- RFC 5722 requires discarding those,
    since overlaps are a classic way to show a monitor different bytes than
    the receiver reassembles."""
    pieces = []
    for packet in fragments:
        header = packet[IPv6ExtHdrFragment]
        pieces.append((int(header.offset) * 8, bytes(header.payload), int(header.m), packet))
    pieces.sort(key=lambda piece: piece[0])
    if pieces[0][0] != 0 or pieces[-1][2] != 0:
        return None
    payload = bytearray()
    for offset, data, more, _packet in pieces:
        if offset != len(payload):
            return None  # gap (offset > len) or overlap (offset < len)
        payload += data
    if any(more == 0 for _o, _d, more, _p in pieces[:-1]):
        return None  # a "last" fragment in the middle -- inconsistent

    first = pieces[0][3]
    full = bytes(first)
    ipv6_bytes = bytes(first[IPv6])
    link_prefix = full[:len(full) - len(ipv6_bytes)]
    frag_layer = first[IPv6ExtHdrFragment]
    frag_offset = len(ipv6_bytes) - len(bytes(frag_layer))
    unfragmentable = bytearray(ipv6_bytes[:frag_offset])

    # The header before the Fragment header must now point at what the
    # Fragment header pointed at.
    previous = frag_layer.underlayer
    if isinstance(previous, IPv6):
        unfragmentable[6] = int(frag_layer.nh)
    else:
        unfragmentable[len(ipv6_bytes) - len(bytes(previous))] = int(frag_layer.nh)
    datagram = bytes(unfragmentable) + bytes(payload)
    datagram = datagram[:4] + (len(datagram) - 40).to_bytes(2, "big") + datagram[6:]

    rebuilt = type(first)(link_prefix + datagram) if link_prefix else IPv6(datagram)
    rebuilt.time = max(p.time for _o, _d, _m, p in pieces)
    return rebuilt


def defragment_ipv6(packets: list[Any]) -> list[Any]:
    """Replace each complete set of IPv6 fragments with the reassembled
    datagram, placed where its LAST fragment arrived (that's when a receiver
    could first deliver it). Incomplete or overlapping sets are left as the
    original fragments, exactly as before this function existed."""
    groups: dict[tuple, list[int]] = {}
    for index, packet in enumerate(packets):
        key = _ipv6_fragment_key(packet)
        if key is not None:
            groups.setdefault(key, []).append(index)
    if not groups:
        return packets

    replace_at: dict[int, Any] = {}
    drop: set[int] = set()
    for indices in groups.values():
        rebuilt = _reassemble_ipv6([packets[i] for i in indices])
        if rebuilt is None:
            continue
        replace_at[max(indices)] = rebuilt
        drop.update(indices)

    out = []
    for index, packet in enumerate(packets):
        if index in replace_at:
            out.append(replace_at[index])
        elif index not in drop:
            out.append(packet)
    return out


def stop_capture(capture: LiveCapture) -> list[Any]:
    """Stop an active live capture session."""
    return capture.stop()


def filter_packets(packets: list[Any], filter_expr: Optional[str] = None,
                    predicate: Optional[Callable[[Any], bool]] = None) -> list[Any]:
    """Apply a filter to a packet list.

    `predicate`, when given, is a plain Python callable — used for filters that
    don't map cleanly to a BPF expression (e.g. "packets belonging to flows over
    N packets"). `filter_expr` is accepted for interface symmetry with
    capture_live_traffic()'s BPF filter, but BPF filtering only applies at
    capture time in scapy — for an already-captured list, translate common BPF
    filters to a predicate instead of re-implementing a BPF parser here.
    """
    if predicate is not None:
        return [p for p in packets if predicate(p)]
    if filter_expr is None:
        return packets
    raise NotImplementedError(
        "BPF-expression filtering on an already-captured packet list is not "
        "implemented — apply the filter at capture time via capture_live_traffic's "
        "filter_expr, or pass a `predicate` callable instead."
    )


def save_pcap(packets: list[Any], file_path: str) -> None:
    """Not in the original function list, but needed to build the Phase 6-8 test
    corpus (Section 23 scenarios) from captured traffic — writes packets back to
    a pcap file so specific test cases can be saved and replayed."""
    wrpcap(file_path, packets)