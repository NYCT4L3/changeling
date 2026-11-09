"""
Small packet helpers shared by every fingerprinting module.

Exists so that IPv4 and IPv6 are handled in ONE place: every find_*_bytes
function needs "which IP sent this packet?" to decide originator vs
responder, and an IPv4-only `packet[IP].src` there silently drops every
IPv6 flow from fingerprinting.
"""

from typing import Any, Optional

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Padding


def packet_src_ip(packet: Any) -> Optional[str]:
    """Source address of an IPv4 or IPv6 packet, or None if it has neither."""
    if IP in packet:
        return packet[IP].src
    if IPv6 in packet:
        return packet[IPv6].src
    return None


def packet_ttl(packet: Any) -> Optional[int]:
    """IPv4 TTL or IPv6 hop limit, or None if the packet has no IP layer."""
    if IP in packet:
        return int(packet[IP].ttl)
    if IPv6 in packet:
        return int(packet[IPv6].hlim)
    return None


def layer_payload(packet: Any, layer: Any) -> bytes:
    """Bytes carried by `layer` (TCP or UDP) WITHOUT link-layer padding.

    Ethernet frames have a 60-byte minimum, so a bare 54-byte TCP ACK is
    padded with zeros. scapy attaches those bytes as a Padding layer under
    TCP, and bytes(packet[TCP].payload) includes them -- six zero bytes that
    look like data at that sequence number. Reassembly then let them
    overwrite the start of the real segment with the same sequence number
    (seen on real captures: a ServerHello became unreadable). Always use
    this instead of bytes(packet[TCP].payload)."""
    if layer not in packet:
        return b""
    data = bytes(packet[layer].payload)
    if Padding in packet:
        pad = len(bytes(packet[Padding]))
        data = data[:len(data) - pad] if pad <= len(data) else b""
    return data


def tcp_payload(packet: Any) -> bytes:
    return layer_payload(packet, TCP)


def udp_payload(packet: Any) -> bytes:
    return layer_payload(packet, UDP)


def reference_lookup(reference_table: Any, layer: str, fingerprint: Optional[str]) -> Optional[dict]:
    """Shared body of every lookup_*_identity function.

    `reference_table` is duck-typed (anything with ReferenceTable's
    `.lookup(layer, fingerprint)`), so fingerprinting modules never import
    changeling.reference -- the no-database boundary stays mechanically true. These
    lookups are OPTIONAL enrichment only and are never called from the core
    detection path. Returns {"layer", "fingerprint", "label", "source"} or None.
    """
    if reference_table is None or not fingerprint:
        return None
    entry = reference_table.lookup(layer, fingerprint)
    if entry is None:
        return None
    return {"layer": entry.layer, "fingerprint": entry.fingerprint, "label": entry.label, "source": entry.source}
