"""
Section 7b -- QUIC / HTTP-3 Analysis (JA4Q).

QUIC carries its TLS 1.3 handshake directly inside QUIC frames, with no TLS
record layer wrapper (RFC 9001 Section 4). Once we decrypt a QUIC Initial
packet (quic_crypto.py) and pull out its CRYPTO frame, what's inside is the
same kind of ClientHello body that tls_parser.py already knows how to read --
so JA4Q reuses tls_parser.parse_client_hello() and tls_fingerprint.py's field
extractors directly, via a small synthetic-record adapter (see
extract_quic_client_hello below). This mirrors JA4's own format, just with a
"q" prefix instead of "t" to mark the transport as QUIC instead of TCP.

VALIDATED: FoxIO's reference implementation emits QUIC's JA4 as the same
"q..." string (their field name is still "ja4"); tests/test_foxio_vectors.py
matches 45 real QUIC ClientHellos (Chrome, incl. multi-packet ClientHellos)
and 23 QUIC server JA4S values from the server Initial packets.
"""

from typing import Optional

from scapy.layers.inet import UDP

from crosslayer.fingerprinting.quic_crypto import decrypt_initial_payload, derive_initial_secrets, derive_packet_protection_keys, remove_header_protection
from crosslayer.fingerprinting.packet_utils import packet_src_ip, reference_lookup, udp_payload
from crosslayer.fingerprinting.quic_parser import decode_varint, looks_like_quic_initial, parse_quic_initial_header
from crosslayer.fingerprinting.tls_fingerprint import ja4_from_client_hello, ja4s_from_server_hello
from crosslayer.fingerprinting.tls_parser import ClientHello, ServerHello, is_hello_retry_request_body, parse_client_hello, parse_server_hello
from crosslayer.fingerprinting.tls_records import HS_SERVER_HELLO, frame_handshake_messages
from crosslayer.models.flow import Direction, Flow

FRAME_TYPE_PADDING = 0x00
FRAME_TYPE_PING = 0x01
FRAME_TYPE_ACK = 0x02
FRAME_TYPE_ACK_ECN = 0x03
FRAME_TYPE_CRYPTO = 0x06


def _udp_payloads(flow: Flow, direction: Direction) -> list[bytes]:
    """Every UDP payload sent in `direction`, in capture order."""
    payloads: list[bytes] = []
    for packet in flow.packets:
        if UDP not in packet:
            continue
        src_ip = packet_src_ip(packet)
        if src_ip is None or flow.direction_of(src_ip, int(packet[UDP].sport)) != direction:
            continue
        payloads.append(udp_payload(packet))
    return payloads


def find_quic_initial_packets(flow: Flow, direction: Direction = Direction.ORIGINATOR) -> list[bytes]:
    """Every datagram in `direction` that starts with a QUIC v1 Initial
    packet, in capture order. RFC 9000 Section 12.2 requires a coalesced
    datagram to put its Initial packet first, so checking the first packet
    is enough; anything coalesced after it (Handshake / 1-RTT packets) is
    ignored by the Initial decryption below, which is bounded by the
    Initial's own Length field."""
    return [p for p in _udp_payloads(flow, direction) if looks_like_quic_initial(p)]


def find_quic_initial_packet(flow: Flow) -> Optional[bytes]:
    """The flow's first client Initial datagram (kept for callers that only
    need one, e.g. to read the original DCID)."""
    packets = find_quic_initial_packets(flow, Direction.ORIGINATOR)
    return packets[0] if packets else None


def decrypt_quic_initial(raw: bytes, keys_dcid: Optional[bytes] = None, server: bool = False) -> Optional[bytes]:
    """Decrypt one QUIC v1 Initial packet. Returns the decrypted frame bytes,
    or None if the packet doesn't parse or fails to authenticate.

    Key choice (RFC 9001 Section 5.2): BOTH directions' Initial keys come
    from the Destination Connection ID of the client's first Initial -- not
    from the DCID in the packet being decrypted. For a client packet those
    are the same (default: `keys_dcid=None` uses the packet's own DCID). A
    server Initial carries the CLIENT's source CID as its DCID, so the
    caller must pass the client's original DCID as `keys_dcid` and
    `server=True` to select the server-side secret."""
    header = parse_quic_initial_header(raw)
    if header is None:
        return None

    client_secret, server_secret = derive_initial_secrets(keys_dcid if keys_dcid is not None else header.dcid)
    key, iv, hp = derive_packet_protection_keys(server_secret if server else client_secret)

    unprotected = remove_header_protection(raw, header.header_end, hp)
    if unprotected is None:
        return None
    first_byte, packet_number, pn_length = unprotected

    return decrypt_initial_payload(
        raw, header.header_end, pn_length, packet_number, first_byte,
        header.length, key, iv,
    )


def _skip_ack_frame(payload: bytes, pos: int, ecn: bool) -> Optional[int]:
    """Return the offset just past an ACK frame whose type byte is at
    `pos - 1` (RFC 9000 Section 19.3): Largest Acknowledged, ACK Delay, ACK
    Range Count, First ACK Range, then Range Count x (Gap, ACK Range
    Length), then three ECN counts for type 0x03. None if truncated."""
    fields = []
    for _ in range(4):
        result = decode_varint(payload, pos)
        if result is None:
            return None
        fields.append(result[0])
        pos += result[1]
    remaining = 2 * fields[2] + (3 if ecn else 0)
    for _ in range(remaining):
        result = decode_varint(payload, pos)
        if result is None:
            return None
        pos += result[1]
    return pos


def crypto_frame_chunks(payload: bytes) -> list[tuple[int, bytes]]:
    """Walk a decrypted Initial payload's frames (RFC 9000 Section 12.4) and
    return every CRYPTO frame (Section 19.6) as (stream_offset, data).

    Skips PADDING, PING and ACK frames -- the only other frames allowed in
    an Initial packet besides CONNECTION_CLOSE (RFC 9000 Table 3). A server
    Initial normally starts with an ACK of the client's Initial, so ACK
    must be understood to reach its CRYPTO frame. Stops (rather than
    guessing) on any other frame type."""
    pos = 0
    chunks: list[tuple[int, bytes]] = []

    while pos < len(payload):
        frame_type = payload[pos]
        pos += 1

        if frame_type in (FRAME_TYPE_PADDING, FRAME_TYPE_PING):
            continue

        if frame_type in (FRAME_TYPE_ACK, FRAME_TYPE_ACK_ECN):
            skipped = _skip_ack_frame(payload, pos, ecn=frame_type == FRAME_TYPE_ACK_ECN)
            if skipped is None:
                break
            pos = skipped
            continue

        if frame_type == FRAME_TYPE_CRYPTO:
            offset_result = decode_varint(payload, pos)
            if offset_result is None:
                break
            crypto_offset, consumed = offset_result
            pos += consumed

            length_result = decode_varint(payload, pos)
            if length_result is None:
                break
            crypto_len, consumed = length_result
            pos += consumed

            data = payload[pos:pos + crypto_len]
            if len(data) < crypto_len:
                break
            pos += crypto_len
            chunks.append((crypto_offset, data))
            continue

        break  # CONNECTION_CLOSE or unexpected -- stop rather than misparse it

    return chunks


def join_crypto_chunks(chunks: list[tuple[int, bytes]]) -> Optional[bytes]:
    """Assemble CRYPTO chunks into the contiguous stream starting at offset
    0. Out-of-order and overlapping (retransmitted) chunks are fine; the
    stream stops at the first missing byte range, so a gap truncates the
    result instead of gluing unrelated bytes together. None if offset 0 was
    never seen."""
    out = bytearray()
    for offset, data in sorted(chunks, key=lambda pair: pair[0]):
        if offset > len(out):
            break
        out += data[len(out) - offset:]
    return bytes(out) if out else None


def extract_crypto_frame_data(payload: bytes) -> Optional[bytes]:
    """CRYPTO stream bytes carried by ONE decrypted Initial payload."""
    return join_crypto_chunks(crypto_frame_chunks(payload))


def _client_initial_dcids(flow: Flow) -> list[bytes]:
    """Distinct DCIDs of the client's Initial packets, in order. Normally
    one; two after a Retry (the client restarts with the DCID the server
    chose, and every later Initial key comes from that new value)."""
    dcids: list[bytes] = []
    for raw in find_quic_initial_packets(flow, Direction.ORIGINATOR):
        header = parse_quic_initial_header(raw)
        if header is not None and header.dcid not in dcids:
            dcids.append(header.dcid)
    return dcids


def _client_crypto_stream(flow: Flow) -> Optional[bytes]:
    """The client's Initial CRYPTO stream. Large ClientHellos (Chrome with
    a post-quantum key share is ~1.8 KB) don't fit in one 1200-byte Initial
    and are split across several packets, so chunks from every client
    Initial with the same DCID are joined by offset. After a Retry the
    latest DCID's packets are used (they carry the ClientHello the server
    actually answered)."""
    dcids = _client_initial_dcids(flow)
    for dcid in reversed(dcids):
        chunks: list[tuple[int, bytes]] = []
        for raw in find_quic_initial_packets(flow, Direction.ORIGINATOR):
            header = parse_quic_initial_header(raw)
            if header is None or header.dcid != dcid:
                continue
            plaintext = decrypt_quic_initial(raw)
            if plaintext is not None:
                chunks.extend(crypto_frame_chunks(plaintext))
        stream = join_crypto_chunks(chunks)
        if stream is not None:
            return stream
    return None


def _server_crypto_stream(flow: Flow) -> Optional[bytes]:
    """The server's Initial CRYPTO stream (its ServerHello), decrypted with
    the server Initial keys derived from the client's DCID. Each candidate
    DCID is tried, latest first, because a Retry changes which one the
    keys come from; AEAD authentication tells us which is right."""
    server_packets = find_quic_initial_packets(flow, Direction.RESPONDER)
    if not server_packets:
        return None
    for dcid in reversed(_client_initial_dcids(flow)):
        chunks: list[tuple[int, bytes]] = []
        for raw in server_packets:
            plaintext = decrypt_quic_initial(raw, keys_dcid=dcid, server=True)
            if plaintext is not None:
                chunks.extend(crypto_frame_chunks(plaintext))
        stream = join_crypto_chunks(chunks)
        if stream is not None:
            return stream
    return None


def _as_tls_record(handshake_bytes: bytes) -> bytes:
    """QUIC carries TLS Handshake messages directly, with NO 5-byte TLS
    record header (RFC 9001 Section 4) -- unlike TCP+TLS, which always has
    one. tls_parser expects that header, so a minimal one is synthesized
    purely as an adapter, reusing the tested ClientHello/ServerHello parsers
    instead of duplicating their extension-walking logic. The length is
    capped at the record maximum the parser can express; the handshake
    message's own 3-byte length still bounds the body."""
    length = min(len(handshake_bytes), 0xFFFF)
    return bytes([0x16, 0x03, 0x01]) + length.to_bytes(2, "big") + handshake_bytes[:length]


def extract_quic_client_hello(flow: Flow) -> Optional[ClientHello]:
    """Locate, decrypt, and parse the flow's QUIC Initial ClientHello.
    Returns None at any stage that fails (not QUIC, decrypt/auth failure, no
    CRYPTO frame, or an unparseable ClientHello body)."""
    crypto_data = _client_crypto_stream(flow)
    if crypto_data is None:
        return None
    return parse_client_hello(_as_tls_record(crypto_data))


def extract_quic_server_hello(flow: Flow) -> Optional[ServerHello]:
    """Decrypt and parse the server's ServerHello from its QUIC Initial
    packets. Needs no key log: server Initial keys are public, like the
    client's. (EncryptedExtensions -- and with it the server's ALPN choice
    -- rides in Handshake packets, whose keys are secret; see
    quic_decrypt.py for the key-log path.)"""
    crypto_data = _server_crypto_stream(flow)
    if crypto_data is None:
        return None
    # After a HelloRetryRequest the server's Initial CRYPTO stream holds the
    # HRR and then, at later offsets, the real ServerHello -- use the latter.
    for message in frame_handshake_messages(crypto_data, (3, 3)):
        if message.msg_type == HS_SERVER_HELLO and not is_hello_retry_request_body(message.body):
            return parse_server_hello(message.as_record())
    return None


def extract_ja4q(flow: Flow) -> Optional[str]:
    """Compute the JA4Q fingerprint string for the flow's QUIC ClientHello.
    Same a_b_c structure as JA4 (built by the same function,
    tls_fingerprint.ja4_from_client_hello), with "q" in place of "t" to mark
    the QUIC transport. Returns None if no QUIC Initial packet could be
    found, decrypted, or parsed."""
    client_hello = extract_quic_client_hello(flow)
    if client_hello is None:
        return None
    return ja4_from_client_hello(client_hello, transport="q")


def extract_quic_ja4s(flow: Flow) -> Optional[str]:
    """JA4S of the server's QUIC ServerHello, with the "q" transport
    prefix FoxIO uses for QUIC."""
    server_hello = extract_quic_server_hello(flow)
    if server_hello is None:
        return None
    return ja4s_from_server_hello(server_hello, transport="q")


def lookup_quic_identity(ja4q: str, reference_table) -> Optional[dict]:
    """Match a JA4Q value against the reference table. Deferred to Week 4
    (reference table). OPTIONAL enrichment path only -- never called from
    the core detection path, same architecture boundary as every other
    lookup_*_identity function in this codebase."""
    return reference_lookup(reference_table, "ja4q", ja4q)
