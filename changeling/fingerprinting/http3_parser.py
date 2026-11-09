"""
HTTP/3 request parsing (RFC 9114) with QPACK header decoding (RFC 9204), over
decrypted QUIC stream data (quic_decrypt.py).

HTTP/3 puts each request on its own client-initiated bidirectional QUIC
stream (ids 0, 4, 8, ...) as a sequence of frames [type varint][length
varint][payload]; the request headers are the first HEADERS frame (type
0x01), compressed with QPACK. QPACK is HPACK's QUIC cousin: a fixed static
table (99 entries, RFC 9204 Appendix A, different from HPACK's), an optional
dynamic table the ENCODER fills through its own unidirectional "encoder
stream" (stream type 0x02), and the same Huffman code as HPACK (reused from
the `hpack` package). Integer and string encodings are HPACK's N-bit prefix
forms.

The dynamic table is rebuilt from the client's encoder stream; its size
limit -- needed to decode the "Required Insert Count" -- is the server's
SETTINGS_QPACK_MAX_TABLE_CAPACITY from the server's control stream (stream
type 0x00). When a header references a dynamic entry that can't be
resolved, decoding returns None instead of a partial header list (a JA4H
over half the headers would be a wrong fingerprint, not a rough one).

Raw-bytes parsing, no QPACK/HTTP/3 library: same house rule as the TLS and
HTTP/2 parsers, so wire order is preserved exactly.
"""

from typing import Optional

from hpack.huffman_table import decode_huffman

from changeling.fingerprinting.quic_parser import decode_varint

FRAME_DATA = 0x00
FRAME_HEADERS = 0x01
FRAME_SETTINGS = 0x04

STREAM_TYPE_CONTROL = 0x00
STREAM_TYPE_PUSH = 0x01
STREAM_TYPE_QPACK_ENCODER = 0x02
STREAM_TYPE_QPACK_DECODER = 0x03

SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0x01

# RFC 9204 Appendix A -- the QPACK static table (index: (name, value)).
STATIC_TABLE: tuple[tuple[str, str], ...] = (
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""), ("content-length", "0"),
    ("cookie", ""), ("date", ""), ("etag", ""), ("if-modified-since", ""), ("if-none-match", ""),
    ("last-modified", ""), ("link", ""), ("location", ""), ("referer", ""), ("set-cookie", ""),
    (":method", "CONNECT"), (":method", "DELETE"), (":method", "GET"), (":method", "HEAD"),
    (":method", "OPTIONS"), (":method", "POST"), (":method", "PUT"), (":scheme", "http"), (":scheme", "https"),
    (":status", "103"), (":status", "200"), (":status", "304"), (":status", "404"), (":status", "503"),
    ("accept", "*/*"), ("accept", "application/dns-message"), ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"), ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"), ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"), ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"), ("cache-control", "no-store"), ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"), ("content-encoding", "gzip"), ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"), ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"), ("content-type", "image/gif"),
    ("content-type", "image/jpeg"), ("content-type", "image/png"), ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"), ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"), ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"), ("vary", "origin"), ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"), (":status", "100"), (":status", "204"), (":status", "206"),
    (":status", "302"), (":status", "400"), (":status", "403"), (":status", "421"), (":status", "425"),
    (":status", "500"), ("accept-language", ""), ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"), ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"), ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"), ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"), ("access-control-request-method", "get"),
    ("access-control-request-method", "post"), ("alt-svc", "clear"), ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"), ("expect-ct", ""), ("forwarded", ""), ("if-range", ""), ("origin", ""),
    ("purpose", "prefetch"), ("server", ""), ("timing-allow-origin", "*"), ("upgrade-insecure-requests", "1"),
    ("user-agent", ""), ("x-forwarded-for", ""), ("x-frame-options", "deny"), ("x-frame-options", "sameorigin"),
)
assert len(STATIC_TABLE) == 99


class QpackError(ValueError):
    pass


# ---------------------------------------------------------------------------
# primitives (HPACK integer/string forms, RFC 7541 5.1/5.2)
# ---------------------------------------------------------------------------

def decode_prefixed_int(data: bytes, pos: int, prefix_bits: int) -> tuple[int, int]:
    if pos >= len(data):
        raise QpackError("truncated integer")
    limit = (1 << prefix_bits) - 1
    value = data[pos] & limit
    pos += 1
    if value < limit:
        return value, pos
    shift = 0
    while True:
        if pos >= len(data) or shift > 62:
            raise QpackError("bad integer")
        byte = data[pos]
        pos += 1
        value += (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, pos


def decode_string(data: bytes, pos: int, prefix_bits: int) -> tuple[str, int]:
    """String literal whose Huffman flag is the bit just above the
    `prefix_bits`-bit length prefix."""
    if pos >= len(data):
        raise QpackError("truncated string")
    huffman = bool(data[pos] & (1 << prefix_bits))
    length, pos = decode_prefixed_int(data, pos, prefix_bits)
    raw = data[pos:pos + length]
    if len(raw) != length:
        raise QpackError("truncated string")
    try:
        text = decode_huffman(raw) if huffman else raw
    except Exception as exc:  # hpack raises its own error type on bad Huffman
        raise QpackError("bad huffman") from exc
    return text.decode("utf-8", errors="replace"), pos + length


# ---------------------------------------------------------------------------
# frames and streams
# ---------------------------------------------------------------------------

def iter_h3_frames(data: bytes) -> list[tuple[int, bytes]]:
    """Complete (type, payload) frames from the start of a stream; a
    truncated trailing frame is dropped."""
    frames, pos = [], 0
    while pos < len(data):
        frame_type = decode_varint(data, pos)
        if frame_type is None:
            break
        length = decode_varint(data, pos + frame_type[1])
        if length is None:
            break
        start = pos + frame_type[1] + length[1]
        if start + length[0] > len(data):
            break
        frames.append((frame_type[0], data[start:start + length[0]]))
        pos = start + length[0]
    return frames


def unidirectional_stream_type(data: bytes) -> Optional[tuple[int, bytes]]:
    """(stream type, remaining bytes) of a unidirectional stream."""
    result = decode_varint(data, 0)
    if result is None:
        return None
    return result[0], data[result[1]:]


def parse_settings(payload: bytes) -> dict[int, int]:
    settings, pos = {}, 0
    while pos < len(payload):
        key = decode_varint(payload, pos)
        if key is None:
            break
        value = decode_varint(payload, pos + key[1])
        if value is None:
            break
        settings[key[0]] = value[0]
        pos += key[1] + value[1]
    return settings


# ---------------------------------------------------------------------------
# QPACK
# ---------------------------------------------------------------------------

def parse_encoder_stream(data: bytes) -> list[tuple[str, str]]:
    """Dynamic-table entries, in insertion order (absolute index = list
    index), from an encoder stream's instructions (RFC 9204 Section 4.3).
    Stops at the first truncated or invalid instruction."""
    table: list[tuple[str, str]] = []
    pos = 0
    try:
        while pos < len(data):
            byte = data[pos]
            if byte & 0x80:                       # Insert with name reference
                static = bool(byte & 0x40)
                index, pos = decode_prefixed_int(data, pos, 6)
                if static:
                    name = STATIC_TABLE[index][0]
                else:
                    name = table[len(table) - 1 - index][0]
                value, pos = decode_string(data, pos, 7)
                table.append((name, value))
            elif byte & 0x40:                     # Insert with literal name
                name, pos = decode_string(data, pos, 5)
                value, pos = decode_string(data, pos, 7)
                table.append((name, value))
            elif byte & 0x20:                     # Set dynamic table capacity
                _capacity, pos = decode_prefixed_int(data, pos, 5)
            else:                                 # Duplicate
                index, pos = decode_prefixed_int(data, pos, 5)
                table.append(table[len(table) - 1 - index])
    except (QpackError, IndexError):
        pass
    return table


def _required_insert_count(encoded: int, max_table_capacity: int, total_inserts: int) -> int:
    """RFC 9204 Section 4.5.1.1."""
    if encoded == 0:
        return 0
    max_entries = max_table_capacity // 32
    full_range = 2 * max_entries
    if full_range == 0 or encoded > full_range:
        raise QpackError("invalid Required Insert Count")
    max_value = total_inserts + max_entries
    max_wrapped = (max_value // full_range) * full_range
    required = max_wrapped + encoded - 1
    if required > max_value:
        if required <= full_range:
            raise QpackError("invalid Required Insert Count")
        required -= full_range
    if required == 0:
        raise QpackError("invalid Required Insert Count")
    return required


def decode_field_section(block: bytes, dynamic_table: Optional[list[tuple[str, str]]] = None,
                         max_table_capacity: int = 0) -> Optional[list[tuple[str, str]]]:
    """Decode one QPACK field section (a HEADERS frame payload) into
    (name, value) pairs in wire order, or None if it can't be decoded
    completely (truncated, malformed, or referencing a dynamic entry we
    don't have)."""
    table = dynamic_table or []
    try:
        encoded_ric, pos = decode_prefixed_int(block, 0, 8)
        required = _required_insert_count(encoded_ric, max_table_capacity, len(table))
        sign = bool(block[pos] & 0x80) if pos < len(block) else False
        delta, pos = decode_prefixed_int(block, pos, 7)
        base = required - delta - 1 if sign else required + delta

        def dynamic(absolute: int) -> tuple[str, str]:
            if not 0 <= absolute < len(table) or absolute >= required:
                raise QpackError("dynamic reference out of range")
            return table[absolute]

        headers: list[tuple[str, str]] = []
        while pos < len(block):
            byte = block[pos]
            if byte & 0x80:                       # Indexed field line
                static = bool(byte & 0x40)
                index, pos = decode_prefixed_int(block, pos, 6)
                headers.append(STATIC_TABLE[index] if static else dynamic(base - 1 - index))
            elif byte & 0x40:                     # Literal with name reference
                static = bool(byte & 0x10)
                index, pos = decode_prefixed_int(block, pos, 4)
                name = STATIC_TABLE[index][0] if static else dynamic(base - 1 - index)[0]
                value, pos = decode_string(block, pos, 7)
                headers.append((name, value))
            elif byte & 0x20:                     # Literal with literal name
                name, pos = decode_string(block, pos, 3)
                value, pos = decode_string(block, pos, 7)
                headers.append((name, value))
            elif byte & 0x10:                     # Indexed with post-base index
                index, pos = decode_prefixed_int(block, pos, 4)
                headers.append(dynamic(base + index))
            else:                                 # Literal with post-base name reference
                index, pos = decode_prefixed_int(block, pos, 3)
                name = dynamic(base + index)[0]
                value, pos = decode_string(block, pos, 7)
                headers.append((name, value))
        return headers
    except (QpackError, IndexError):
        return None


def first_request_headers(client_streams: dict[int, bytes], server_streams: dict[int, bytes]
                          ) -> Optional[list[tuple[str, str]]]:
    """Headers of the first HTTP/3 request: the first HEADERS frame on the
    lowest client-initiated bidirectional stream (id % 4 == 0), decoded with
    the dynamic table the client's QPACK encoder stream built and the
    capacity the server allowed in its SETTINGS."""
    encoder_data = b""
    for stream_id, data in client_streams.items():
        if stream_id % 4 == 2:
            typed = unidirectional_stream_type(data)
            if typed is not None and typed[0] == STREAM_TYPE_QPACK_ENCODER:
                encoder_data = typed[1]
    max_capacity = 0
    for stream_id, data in server_streams.items():
        if stream_id % 4 == 3:
            typed = unidirectional_stream_type(data)
            if typed is not None and typed[0] == STREAM_TYPE_CONTROL:
                for frame_type, payload in iter_h3_frames(typed[1]):
                    if frame_type == FRAME_SETTINGS:
                        max_capacity = parse_settings(payload).get(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0)
                        break
    table = parse_encoder_stream(encoder_data) if encoder_data else []

    for stream_id in sorted(s for s in client_streams if s % 4 == 0):
        for frame_type, payload in iter_h3_frames(client_streams[stream_id]):
            if frame_type == FRAME_HEADERS:
                return decode_field_section(payload, table, max_capacity)
    return None
