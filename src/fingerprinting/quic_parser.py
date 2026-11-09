"""
Manual, dependency-free QUIC long-header packet parser (Initial packets only).

QUIC (RFC 9000) wraps its TLS 1.3 handshake inside UDP datagrams instead of a
plain TCP byte stream. The very first packet a QUIC client sends is an
"Initial" packet: a long-header packet carrying a CRYPTO frame with (a
fragment of) the TLS ClientHello. Unlike the rest of the handshake, Initial
packets are "protected" with a key that is PUBLICLY DERIVABLE (not secret) --
QUIC does this deliberately so that any observer, not just the two endpoints,
can parse the Initial packet. That public derivability is exactly what makes
JA4Q possible without breaking into anything.

This module only parses the VISIBLE long-header fields (version, connection
IDs, token, length) needed to locate the protected packet-number field and
the encrypted payload. The actual decryption (removing header protection +
AEAD) is quic_crypto.py's job, not this file's -- same separation of concerns
as tls_parser.py (dumb byte reader) vs tls_fingerprint.py (JA4 logic).

Scope: QUIC version 1 only (RFC 9000/9001). QUIC version 2 (RFC 9369) uses a
different salt, different label strings, and a different long-packet-type
bit mapping -- out of scope for this project. A v2 packet will simply fail
the version check below and be treated as "not QUIC Initial", not silently
mishandled.

Reference: RFC 9000 Section 17.2 (Long Header Packets), Section 17.2.2
(Initial Packet), Section 16 (variable-length integers).
"""

import struct
from typing import Optional

LONG_HEADER_FORM_BIT = 0x80
FIXED_BIT = 0x40
LONG_PACKET_TYPE_MASK = 0x30
INITIAL_PACKET_TYPE = 0x00  # (byte0 & 0x30) >> 4 == 0 identifies "Initial"

QUIC_VERSION_1 = 0x00000001


def decode_varint(data: bytes, offset: int) -> Optional[tuple[int, int]]:
    """Decode one QUIC variable-length integer (RFC 9000 Section 16) starting
    at `offset`. Returns (value, bytes_consumed), or None if there isn't
    enough data to read it. The top 2 bits of the first byte select the
    encoded length: 00->1 byte, 01->2 bytes, 10->4 bytes, 11->8 bytes; the
    remaining 6 bits plus any following bytes form the value, big-endian."""
    if offset >= len(data):
        return None
    first = data[offset]
    length = 1 << (first >> 6)
    if offset + length > len(data):
        return None
    value = first & 0x3F
    for i in range(1, length):
        value = (value << 8) | data[offset + i]
    return value, length


class QuicInitialHeader:
    """Structured result of parsing a QUIC Initial packet's long header. The
    first byte and packet number are still HEADER-PROTECTED at this point --
    see quic_crypto.remove_header_protection() to unmask them."""

    def __init__(self) -> None:
        self.protected_first_byte: int = 0
        self.version: int = 0
        self.dcid: bytes = b""
        self.scid: bytes = b""
        self.token: bytes = b""
        self.length: int = 0        # length of (packet number + payload) that follows
        self.header_end: int = 0    # offset where the (protected) packet number begins
        self.raw: bytes = b""       # the full original packet, needed later for AAD/sample


def looks_like_quic_initial(data: bytes) -> bool:
    """Cheap pre-check using only the bits that are ALWAYS visible (header
    protection only ever touches the bottom 4 bits of byte 0) plus the
    version field -- lets us recognize a candidate Initial packet before
    attempting any parsing or decryption."""
    if len(data) < 5:
        return False
    first = data[0]
    if not (first & LONG_HEADER_FORM_BIT):
        return False
    if not (first & FIXED_BIT):
        return False
    if (first & LONG_PACKET_TYPE_MASK) != INITIAL_PACKET_TYPE:
        return False
    (version,) = struct.unpack("!I", data[1:5])
    return version == QUIC_VERSION_1


def parse_quic_initial_header(data: bytes) -> Optional[QuicInitialHeader]:
    """Parse the long-header fields of a QUIC v1 Initial packet, up to (but
    not including) the still-protected packet-number field. Returns None if
    the packet doesn't look like a QUIC v1 Initial packet, or is too short/
    malformed to parse safely."""
    if not looks_like_quic_initial(data):
        return None

    pos = 0
    protected_first_byte = data[pos]
    pos += 1

    version = struct.unpack("!I", data[pos:pos + 4])[0]
    pos += 4

    if pos >= len(data):
        return None
    dcid_len = data[pos]
    pos += 1
    dcid = data[pos:pos + dcid_len]
    pos += dcid_len

    if pos >= len(data):
        return None
    scid_len = data[pos]
    pos += 1
    scid = data[pos:pos + scid_len]
    pos += scid_len

    token_result = decode_varint(data, pos)
    if token_result is None:
        return None
    token_len, consumed = token_result
    pos += consumed
    token = data[pos:pos + token_len]
    pos += token_len

    length_result = decode_varint(data, pos)
    if length_result is None:
        return None
    length, consumed = length_result
    pos += consumed

    header = QuicInitialHeader()
    header.protected_first_byte = protected_first_byte
    header.version = version
    header.dcid = dcid
    header.scid = scid
    header.token = token
    header.length = length
    header.header_end = pos
    header.raw = data
    return header
