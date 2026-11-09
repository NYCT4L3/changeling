"""
TLS record layer walking over a reassembled TCP stream.

A TLS stream is a sequence of records: [type(1) version(2) length(2) payload].
Handshake messages ([type(1) length(3) body]) can be split across records and
several can share one record, so they are re-framed from the concatenated
payloads of consecutive handshake records.

`plaintext_handshake(flow, direction)` returns the handshake messages sent
before encryption starts in that direction -- i.e. up to the first
ChangeCipherSpec or application_data record:
  client: ClientHello (TLS 1.2: also ClientKeyExchange / Certificate)
  server: ServerHello (TLS 1.2: also Certificate, ServerKeyExchange, ServerHelloDone)

It reads the reassembled stream first and falls back to scanning single TCP
segments when the stream doesn't parse (e.g. hand-built test packets that all
reuse sequence number 0).
"""

from dataclasses import dataclass
from typing import Optional

from changeling.fingerprinting.tcp_stream import TCPStream, direction_payloads, reassemble_stream
from changeling.fingerprinting.tls_parser import is_hello_retry_request_body
from changeling.models.flow import Direction, Flow

CONTENT_CHANGE_CIPHER_SPEC = 0x14
CONTENT_ALERT = 0x15
CONTENT_HANDSHAKE = 0x16
CONTENT_APPLICATION_DATA = 0x17
_VALID_CONTENT_TYPES = {CONTENT_CHANGE_CIPHER_SPEC, CONTENT_ALERT, CONTENT_HANDSHAKE, CONTENT_APPLICATION_DATA}

HS_CLIENT_HELLO = 0x01
HS_SERVER_HELLO = 0x02
HS_NEW_SESSION_TICKET = 0x04
HS_KEY_UPDATE = 0x18
HS_ENCRYPTED_EXTENSIONS = 0x08
HS_CERTIFICATE = 0x0B
HS_FINISHED = 0x14

MAX_RECORD_PAYLOAD = (1 << 14) + 2048  # RFC 8446 5.2 upper bound for ciphertext


@dataclass(frozen=True)
class TLSRecord:
    content_type: int
    version: tuple[int, int]
    payload: bytes
    header: bytes   # the 5 raw header bytes -- the AAD for TLS 1.3 decryption


@dataclass(frozen=True)
class HandshakeMessage:
    msg_type: int
    body: bytes
    record_version: tuple[int, int]

    def as_record(self) -> bytes:
        """Re-wrap as a single TLS record, the shape tls_parser expects."""
        message = bytes([self.msg_type]) + len(self.body).to_bytes(3, "big") + self.body
        length = min(len(message), 0xFFFF)
        return bytes([CONTENT_HANDSHAKE, *self.record_version]) + length.to_bytes(2, "big") + message[:length]


def iter_records(stream: bytes) -> list[TLSRecord]:
    """Split `stream` into TLS records. Stops at the first thing that isn't a
    plausible record header, or at a truncated final record."""
    records: list[TLSRecord] = []
    pos = 0
    while pos + 5 <= len(stream):
        content_type = stream[pos]
        major = stream[pos + 1]
        if content_type not in _VALID_CONTENT_TYPES or major != 3:
            break
        length = int.from_bytes(stream[pos + 3:pos + 5], "big")
        if length > MAX_RECORD_PAYLOAD or pos + 5 + length > len(stream):
            break
        records.append(TLSRecord(content_type, (major, stream[pos + 2]), stream[pos + 5:pos + 5 + length],
                                 stream[pos:pos + 5]))
        pos += 5 + length
    return records


def _plausible_header(data: bytes, pos: int) -> Optional[int]:
    """Length of a plausible TLS record header at `pos`, else None. Only
    the record versions real stacks put on encrypted / post-hello records
    (3,1)-(3,3) are accepted -- stricter than iter_records, because here
    we are searching arbitrary bytes for a boundary."""
    if pos + 5 > len(data):
        return None
    if data[pos] not in _VALID_CONTENT_TYPES or data[pos + 1] != 3 or data[pos + 2] not in (1, 2, 3):
        return None
    length = int.from_bytes(data[pos + 3:pos + 5], "big")
    return length if 0 < length <= MAX_RECORD_PAYLOAD else None


def find_record_boundary(data: bytes, chained: int = 2, first_type: Optional[int] = None,
                         limit: Optional[int] = None) -> Optional[int]:
    """First offset in `data` where TLS records start again after a TCP gap.

    A run that begins after a hole usually starts mid-record. A candidate
    offset is accepted when a plausible header there is followed by
    `chained` more plausible headers exactly where the lengths say -- or by
    the end of the run, which is where a short run legitimately ends. A
    random 5-byte match passing two chained checks is very unlikely, and
    the decryption step re-checks every record with its AEAD/MAC anyway,
    so a false boundary can't produce plaintext.

    `first_type` requires the first record to have that content type;
    `limit` caps how far into `data` a start is searched for."""
    for start in range(len(data) if limit is None else min(len(data), limit)):
        if first_type is not None and data[start] != first_type:
            continue
        pos, ok = start, True
        for _ in range(chained + 1):
            length = _plausible_header(data, pos)
            if length is None:
                ok = False
                break
            pos += 5 + length
            if pos >= len(data):
                break
        if ok:
            return start
    return None


def record_runs(stream: TCPStream) -> list[list[TLSRecord]]:
    """TLS records of every contiguous piece of a TCP stream. runs[0] is
    walked from the stream start (identical to iter_records(stream.data));
    each later piece -- bytes after a capture gap -- is walked from the
    first re-synchronised record boundary. Empty pieces are dropped."""
    out: list[list[TLSRecord]] = []
    for index, (_offset, data) in enumerate(stream.runs or ((0, stream.data),)):
        if index == 0:
            records = _stream_records(data)
        else:
            boundary = find_record_boundary(data)
            records = iter_records(data[boundary:]) if boundary is not None else []
        if records:
            out.append(records)
    return out


def frame_handshake_messages(data: bytes, record_version: tuple[int, int]) -> list[HandshakeMessage]:
    """Split concatenated handshake bytes into messages; a truncated trailing
    message is dropped rather than returned partial."""
    messages: list[HandshakeMessage] = []
    pos = 0
    while pos + 4 <= len(data):
        msg_type = data[pos]
        length = int.from_bytes(data[pos + 1:pos + 4], "big")
        if pos + 4 + length > len(data):
            break
        messages.append(HandshakeMessage(msg_type, data[pos + 4:pos + 4 + length], record_version))
        pos += 4 + length
    return messages


def _contains_hello_retry_request(data: bytes) -> bool:
    return any(m.msg_type == HS_SERVER_HELLO and is_hello_retry_request_body(m.body)
               for m in frame_handshake_messages(data, (3, 3)))


def _plaintext_from_records(records: list[TLSRecord]) -> list[HandshakeMessage]:
    """Handshake messages up to the point where encryption starts.

    A ChangeCipherSpec normally ends the plaintext part (TLS 1.2: the next
    handshake record is the encrypted Finished). One exception: a TLS 1.3
    server that sent a HelloRetryRequest follows it with a middlebox-
    compatibility CCS (RFC 8446 Appendix D.4) and then its REAL ServerHello
    in plaintext. TLS 1.3 never encrypts under content type 22, so after an
    HRR a CCS is skipped instead of ending the walk."""
    buffer = bytearray()
    version: Optional[tuple[int, int]] = None
    for record in records:
        if record.content_type == CONTENT_CHANGE_CIPHER_SPEC and _contains_hello_retry_request(bytes(buffer)):
            continue
        if record.content_type != CONTENT_HANDSHAKE:
            break  # CCS or application data: everything after is encrypted
        version = version or record.version
        buffer += record.payload
    return frame_handshake_messages(bytes(buffer), version or (3, 1))


# How far into a stream a TLS handshake may start when something else came
# first: an HTTP CONNECT exchange or SOCKS negotiation with a proxy, or a
# STARTTLS-style plaintext preamble.
MAX_PREAMBLE_BYTES = 8192


def _stream_records(data: bytes) -> list[TLSRecord]:
    """TLS records of a stream: from offset 0 when it starts with TLS, else
    from the first handshake record within MAX_PREAMBLE_BYTES (tunnelled
    TLS: CONNECT / SOCKS / STARTTLS put plaintext in front of the
    ClientHello and ServerHello)."""
    records = iter_records(data)
    if records:
        return records
    start = find_record_boundary(data, first_type=CONTENT_HANDSHAKE, limit=MAX_PREAMBLE_BYTES)
    return iter_records(data[start:]) if start is not None else []


def plaintext_handshake(flow: Flow, direction: Direction) -> list[HandshakeMessage]:
    """Plaintext handshake messages sent in `direction` before encryption."""
    stream = reassemble_stream(flow, direction)
    messages = _plaintext_from_records(_stream_records(stream.data))
    if messages:
        return messages
    # Fallback: segment-by-segment, first segment that yields any messages.
    for payload in direction_payloads(flow, direction):
        messages = _plaintext_from_records(iter_records(payload))
        if messages:
            return messages
    return []


def find_server_hello_message(flow: Flow) -> Optional[HandshakeMessage]:
    """The server's REAL ServerHello: the first ServerHello that is not a
    HelloRetryRequest. A capture holding only the HRR (cut off before the
    real one) yields None -- an HRR's extensions (cookie, a single
    key_share group) describe a retry request, not the negotiated session,
    so treating it as the ServerHello would mislead the server-side checks."""
    candidates = list(plaintext_handshake(flow, Direction.RESPONDER))
    for payload in direction_payloads(flow, Direction.RESPONDER):
        candidates.extend(_plaintext_from_records(iter_records(payload)))
    for message in candidates:
        if message.msg_type == HS_SERVER_HELLO and not is_hello_retry_request_body(message.body):
            return message
    return None


def saw_hello_retry_request(flow: Flow) -> bool:
    return any(m.msg_type == HS_SERVER_HELLO and is_hello_retry_request_body(m.body)
               for m in plaintext_handshake(flow, Direction.RESPONDER))


def find_handshake_message(flow: Flow, direction: Direction, msg_type: int) -> Optional[HandshakeMessage]:
    """First plaintext handshake message of `msg_type`: reassembled stream
    first, then each segment on its own."""
    for message in plaintext_handshake(flow, direction):
        if message.msg_type == msg_type:
            return message
    for payload in direction_payloads(flow, direction):
        for message in _plaintext_from_records(iter_records(payload)):
            if message.msg_type == msg_type:
                return message
    return None
