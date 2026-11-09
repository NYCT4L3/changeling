"""
Manual, dependency-free TLS ClientHello byte parser.

Deliberately NOT built on scapy's TLS layer (or any library's "understanding" of
TLS) — JA4 is computed directly from the raw record/handshake bytes, and a full
protocol dissector sits between us and those bytes in ways that can silently
normalize or reorder things the fingerprint needs preserved (extension order,
raw option bytes, etc). This parses only what JA4 needs: enough of the
ClientHello structure to pull out versions, cipher suites, extensions, SNI,
ALPN, supported groups, and signature algorithms — in their original order.

Reference: TLS 1.3 (RFC 8446) ClientHello structure, TLS extensions (RFC 8446 §4.2).
GREASE reserved values: RFC 8701.
"""

import struct
from typing import Any, Optional

TLS_HANDSHAKE_CONTENT_TYPE = 0x16
TLS_CLIENT_HELLO_TYPE = 0x01

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_ALPN = 0x0010
EXT_SUPPORTED_VERSIONS = 0x002B

TLS_SERVER_HELLO_TYPE = 0x02

# RFC 8446 Section 4.1.3: a HelloRetryRequest is a ServerHello whose random
# is this fixed value, SHA-256("HelloRetryRequest"). The server sends it when
# none of the client's key shares suit it; the client then sends a second
# ClientHello and the REAL ServerHello follows.
HELLO_RETRY_REQUEST_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def is_hello_retry_request_body(server_hello_body: bytes) -> bool:
    """True if a ServerHello message BODY (after the 4-byte handshake
    header) is a HelloRetryRequest: legacy_version(2) then the HRR random."""
    return server_hello_body[2:34] == HELLO_RETRY_REQUEST_RANDOM

# RFC 8701 GREASE values — 16 reserved (high nibble == low nibble, both 0xA),
# used by clients to test extension/version tolerance. Must be excluded from
# cipher/extension counts and hashes wherever they appear.
GREASE_VALUES = frozenset(
    (b << 8) | b for b in (0x0A, 0x1A, 0x2A, 0x3A, 0x4A, 0x5A, 0x6A, 0x7A,
                            0x8A, 0x9A, 0xAA, 0xBA, 0xCA, 0xDA, 0xEA, 0xFA)
)


def is_grease(value: int) -> bool:
    return value in GREASE_VALUES


class ClientHello:
    """Structured result of parsing a ClientHello. All list fields preserve the
    original wire order — sorting (where JA4 requires it) happens downstream in
    tls_fingerprint.py, not here, so this class stays a faithful record of what
    was actually sent."""

    def __init__(self) -> None:
        self.record_version: tuple[int, int] = (0, 0)
        self.legacy_version: tuple[int, int] = (0, 0)
        self.random: bytes = b""   # 32 bytes; keys the matching SSLKEYLOGFILE entry
        self.cipher_suites: list[int] = []
        self.compression_methods: list[int] = []
        self.extensions: list[tuple[int, bytes]] = []  # (type, raw_data), original order
        self.sni: Optional[str] = None
        self.alpn_protocols: list[str] = []
        self.supported_groups: list[int] = []
        self.signature_algorithms: list[int] = []
        self.supported_versions: list[int] = []  # from the supported_versions extension, if present


def _parse_server_name_extension(data: bytes) -> Optional[str]:
    if len(data) < 2:
        return None
    (list_len,) = struct.unpack("!H", data[0:2])
    pos = 2
    end = 2 + list_len
    while pos + 3 <= end and pos + 3 <= len(data):
        name_type = data[pos]
        (name_len,) = struct.unpack("!H", data[pos + 1:pos + 3])
        name_start = pos + 3
        name_end = name_start + name_len
        if name_type == 0 and name_end <= len(data):  # host_name
            # The wire value is already ASCII/punycode-encoded (e.g. "xn--..."
            # for internationalized domains) — no idna decoding needed, and
            # Python's idna codec doesn't support errors="replace" anyway.
            return data[name_start:name_end].decode("ascii", errors="replace")
        pos = name_end
    return None


def _parse_alpn_extension(data: bytes) -> list[str]:
    protocols: list[str] = []
    if len(data) < 2:
        return protocols
    (list_len,) = struct.unpack("!H", data[0:2])
    pos = 2
    end = min(2 + list_len, len(data))
    while pos < end:
        proto_len = data[pos]
        pos += 1
        proto = data[pos:pos + proto_len]
        pos += proto_len
        protocols.append(proto.decode("ascii", errors="replace"))
    return protocols


def _parse_u16_list_extension(data: bytes, has_length_prefix: bool = True) -> list[int]:
    """Parses extensions shaped as: [2-byte list length][2-byte values...]."""
    values: list[int] = []
    if has_length_prefix:
        if len(data) < 2:
            return values
        payload = data[2:]
    else:
        payload = data
    for i in range(0, len(payload) - 1, 2):
        (v,) = struct.unpack("!H", payload[i:i + 2])
        values.append(v)
    return values


def _parse_supported_versions_extension(data: bytes) -> list[int]:
    """ClientHello supported_versions is [1-byte list length][2-byte versions...]
    — a 1-byte length prefix, unlike most other extensions."""
    if len(data) < 1:
        return []
    list_len = data[0]
    payload = data[1:1 + list_len]
    versions = []
    for i in range(0, len(payload) - 1, 2):
        (v,) = struct.unpack("!H", payload[i:i + 2])
        versions.append(v)
    return versions


def parse_client_hello(raw: bytes) -> Optional[ClientHello]:
    """Parse a raw TLS record containing a ClientHello handshake message.

    `raw` is expected to start at the TLS record layer (content type byte).
    Returns None if `raw` doesn't look like a ClientHello, or is too short/
    truncated to parse safely (e.g. the ClientHello was fragmented across
    multiple TCP segments — reassembly is not handled here; see the caller in
    tls_fingerprint.py for that limitation).
    """
    if len(raw) < 6 or raw[0] != TLS_HANDSHAKE_CONTENT_TYPE:
        return None

    record_version = (raw[1], raw[2])
    (record_len,) = struct.unpack("!H", raw[3:5])
    handshake = raw[5:5 + record_len]
    if len(handshake) < 4 or handshake[0] != TLS_CLIENT_HELLO_TYPE:
        return None

    hs_len = int.from_bytes(handshake[1:4], "big")
    body = handshake[4:4 + hs_len]
    if len(body) < 34:  # client_version(2) + random(32) minimum
        return None

    pos = 0
    legacy_version = (body[pos], body[pos + 1])
    pos += 2
    client_random = body[pos:pos + 32]
    pos += 32

    session_id_len = body[pos]
    pos += 1 + session_id_len

    if pos + 2 > len(body):
        return None
    (cipher_len,) = struct.unpack("!H", body[pos:pos + 2])
    pos += 2
    cipher_bytes = body[pos:pos + cipher_len]
    pos += cipher_len
    cipher_suites = [struct.unpack("!H", cipher_bytes[i:i + 2])[0] for i in range(0, len(cipher_bytes) - 1, 2)]

    if pos + 1 > len(body):
        return None
    compression_len = body[pos]
    pos += 1
    compression_methods = list(body[pos:pos + compression_len])
    pos += compression_len

    extensions: list[tuple[int, bytes]] = []
    sni = None
    alpn_protocols: list[str] = []
    supported_groups: list[int] = []
    signature_algorithms: list[int] = []
    supported_versions: list[int] = []

    if pos + 2 <= len(body):
        (ext_total_len,) = struct.unpack("!H", body[pos:pos + 2])
        pos += 2
        ext_end = min(pos + ext_total_len, len(body))

        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", body[pos:pos + 4])
            pos += 4
            ext_data = body[pos:pos + ext_len]
            pos += ext_len

            extensions.append((ext_type, ext_data))

            if ext_type == EXT_SERVER_NAME:
                sni = _parse_server_name_extension(ext_data)
            elif ext_type == EXT_ALPN:
                alpn_protocols = _parse_alpn_extension(ext_data)
            elif ext_type == EXT_SUPPORTED_GROUPS:
                supported_groups = _parse_u16_list_extension(ext_data)
            elif ext_type == EXT_SIGNATURE_ALGORITHMS:
                signature_algorithms = _parse_u16_list_extension(ext_data)
            elif ext_type == EXT_SUPPORTED_VERSIONS:
                supported_versions = _parse_supported_versions_extension(ext_data)

    result = ClientHello()
    result.record_version = record_version
    result.legacy_version = legacy_version
    result.random = client_random
    result.cipher_suites = cipher_suites
    result.compression_methods = compression_methods
    result.extensions = extensions
    result.sni = sni
    result.alpn_protocols = alpn_protocols
    result.supported_groups = supported_groups
    result.signature_algorithms = signature_algorithms
    result.supported_versions = supported_versions
    return result


class ServerHello:
    """Structured result of parsing a ServerHello. Unlike ClientHello, the server
    picks exactly ONE cipher suite (not a list) and typically sends far fewer
    extensions — no SNI echo, no signature_algorithms (that's client-only)."""

    def __init__(self) -> None:
        self.record_version: tuple[int, int] = (0, 0)
        self.legacy_version: tuple[int, int] = (0, 0)
        self.random: bytes = b""   # 32 bytes; needed for TLS 1.2 key derivation
        self.cipher_suite: int = 0
        self.compression_method: int = 0
        self.extensions: list[tuple[int, bytes]] = []
        self.alpn_protocol: Optional[str] = None
        self.supported_version: Optional[int] = None  # single 2-byte version, not a list

    @property
    def is_hello_retry_request(self) -> bool:
        return self.random == HELLO_RETRY_REQUEST_RANDOM


def parse_server_hello(raw: bytes) -> Optional[ServerHello]:
    """Parse a raw TLS record containing a ServerHello handshake message.
    Same structural assumptions/limitations as parse_client_hello() (single
    TCP segment, `raw` starts at the record layer)."""
    if len(raw) < 6 or raw[0] != TLS_HANDSHAKE_CONTENT_TYPE:
        return None

    record_version = (raw[1], raw[2])
    (record_len,) = struct.unpack("!H", raw[3:5])
    handshake = raw[5:5 + record_len]
    if len(handshake) < 4 or handshake[0] != TLS_SERVER_HELLO_TYPE:
        return None

    hs_len = int.from_bytes(handshake[1:4], "big")
    body = handshake[4:4 + hs_len]
    if len(body) < 34:
        return None

    pos = 0
    legacy_version = (body[pos], body[pos + 1])
    pos += 2
    server_random = body[pos:pos + 32]
    pos += 32

    session_id_len = body[pos]
    pos += 1 + session_id_len

    if pos + 2 > len(body):
        return None
    cipher_suite = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 2

    if pos + 1 > len(body):
        return None
    compression_method = body[pos]
    pos += 1

    extensions: list[tuple[int, bytes]] = []
    alpn_protocol: Optional[str] = None
    supported_version: Optional[int] = None

    if pos + 2 <= len(body):
        (ext_total_len,) = struct.unpack("!H", body[pos:pos + 2])
        pos += 2
        ext_end = min(pos + ext_total_len, len(body))

        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", body[pos:pos + 4])
            pos += 4
            ext_data = body[pos:pos + ext_len]
            pos += ext_len

            extensions.append((ext_type, ext_data))

            if ext_type == EXT_ALPN:
                protocols = _parse_alpn_extension(ext_data)
                if protocols:
                    alpn_protocol = protocols[0]  # server chooses exactly one
            elif ext_type == EXT_SUPPORTED_VERSIONS:
                # ServerHello's supported_versions is just a single 2-byte
                # version — no 1-byte list-length prefix like ClientHello's.
                if len(ext_data) >= 2:
                    supported_version = struct.unpack("!H", ext_data[0:2])[0]

    result = ServerHello()
    result.record_version = record_version
    result.legacy_version = legacy_version
    result.random = server_random
    result.cipher_suite = cipher_suite
    result.compression_method = compression_method
    result.extensions = extensions
    result.alpn_protocol = alpn_protocol
    result.supported_version = supported_version
    return result