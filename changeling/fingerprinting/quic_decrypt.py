"""
QUIC packet-protection decryption with a TLS key log -- the QUIC equivalent
of tls_decrypt.py, for YOUR OWN captures.

Initial packets are decryptable by anyone (quic_fingerprint.py), but they
only carry the ClientHello and ServerHello. Everything else -- the server's
EncryptedExtensions (its ALPN choice), its certificate, and the HTTP/3
requests -- rides in Handshake and 1-RTT packets protected with the TLS 1.3
traffic secrets. Browsers and curl write those secrets to SSLKEYLOGFILE with
the same labels as TLS over TCP, matched by the ClientHello random:

  CLIENT_/SERVER_HANDSHAKE_TRAFFIC_SECRET  -> Handshake packets
  CLIENT_/SERVER_TRAFFIC_SECRET_0          -> 1-RTT (short header) packets
  CLIENT_EARLY_TRAFFIC_SECRET              -> 0-RTT packets (client only)

What this module does (RFC 9001 Sections 5.1-5.6, RFC 9000 Section 17):
  - QUIC keys from a TLS secret: HKDF-Expand-Label "quic key" / "quic iv" /
    "quic hp" with the negotiated suite's hash (AES-128-GCM, AES-256-GCM,
    ChaCha20-Poly1305 -- the three TLS 1.3 suites QUIC allows).
  - Header protection removal: AES-ECB mask, or ChaCha20 mask for the
    ChaCha suite; long headers protect 4 bits of byte 0, short headers 5.
  - Full packet numbers from truncated ones (RFC 9000 Appendix A.3), per
    packet-number space.
  - Key updates: a flipped Key Phase bit in a short header means the sender
    moved to the next secret, HKDF-Expand-Label(secret, "quic ku") (RFC 9001
    Section 6). The header-protection key never changes.
  - Coalesced packets: several long-header packets (bounded by their Length
    field) and at most one trailing short-header packet per datagram.
  - Frame walking over EVERY frame type in RFC 9000 Section 19 (plus
    DATAGRAM, RFC 9221), collecting CRYPTO data per packet-number space and
    STREAM data per stream id. An unknown frame type stops that packet's
    walk rather than misparsing it.

Short headers don't encode the Destination Connection ID length; it's the
length of the CID the peer chose in its long-header packets (client->server
uses the server's Source CID length and vice versa). A peer switching to a
CID of a different length via NEW_CONNECTION_ID is not followed -- such
packets just fail to authenticate (documented gap).

Not handled: QUIC version 2, packets after connection migration to a new
path with a different CID length (above), and stateless resets. Like
tls_decrypt.py, this only RECOVERS data and never judges it; nothing is
guessed -- every packet must pass AEAD authentication to count.
"""

import hashlib
from dataclasses import dataclass, field
from typing import Callable, Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from changeling.fingerprinting.quic_fingerprint import (
    _udp_payloads,
    extract_quic_client_hello,
    extract_quic_server_hello,
    join_crypto_chunks,
)
from changeling.fingerprinting.quic_parser import QUIC_VERSION_1, decode_varint
from changeling.fingerprinting.tls_decrypt import (
    KeyLog,
    _parse_encrypted_extensions_alpn,
    hkdf_expand_label,
    tls13_certificate_list_from_messages,
    tls13_leaf_certificate_from_messages,
)
from changeling.fingerprinting.tls_records import HS_ENCRYPTED_EXTENSIONS, frame_handshake_messages
from changeling.models.flow import Direction, Flow

# TLS 1.3 suites allowed in QUIC: suite -> (hash, key length, aead kind)
QUIC_SUITES = {
    0x1301: (hashlib.sha256, 16, "gcm"),
    0x1302: (hashlib.sha384, 32, "gcm"),
    0x1303: (hashlib.sha256, 32, "chacha"),
}

LONG_INITIAL, LONG_0RTT, LONG_HANDSHAKE, LONG_RETRY = 0, 1, 2, 3
SPACE_INITIAL, SPACE_HANDSHAKE, SPACE_APP = "initial", "handshake", "app"


# ---------------------------------------------------------------------------
# keys and header protection
# ---------------------------------------------------------------------------

class QuicKeys:
    """Packet-protection keys for one direction and one secret."""

    def __init__(self, secret: bytes, hash_fn: Callable, key_len: int, kind: str, hp: Optional[bytes] = None):
        self.secret, self.hash_fn, self.key_len, self.kind = secret, hash_fn, key_len, kind
        self.key = hkdf_expand_label(secret, "quic key", key_len, hash_fn)
        self.iv = hkdf_expand_label(secret, "quic iv", 12, hash_fn)
        # A key update keeps the header-protection key (RFC 9001 Section 6.1).
        self.hp = hp if hp is not None else hkdf_expand_label(secret, "quic hp", key_len, hash_fn)
        self.aead = AESGCM(self.key) if kind == "gcm" else ChaCha20Poly1305(self.key)

    def next_phase(self) -> "QuicKeys":
        next_secret = hkdf_expand_label(self.secret, "quic ku", self.hash_fn().digest_size, self.hash_fn)
        return QuicKeys(next_secret, self.hash_fn, self.key_len, self.kind, hp=self.hp)

    def mask(self, sample: bytes) -> bytes:
        """5-byte header-protection mask (RFC 9001 Sections 5.4.3 / 5.4.4)."""
        if self.kind == "chacha":
            # counter = sample[0:4] (little-endian), nonce = sample[4:16]:
            # exactly cryptography's 16-byte ChaCha20 "nonce" layout.
            encryptor = Cipher(algorithms.ChaCha20(self.hp, sample[:16]), mode=None).encryptor()
            return encryptor.update(b"\x00" * 5)
        encryptor = Cipher(algorithms.AES(self.hp), modes.ECB()).encryptor()
        return (encryptor.update(sample[:16]) + encryptor.finalize())[:5]

    def open(self, packet_number: int, ciphertext: bytes, aad: bytes) -> Optional[bytes]:
        nonce = bytes(a ^ b for a, b in zip(self.iv, packet_number.to_bytes(12, "big")))
        try:
            return self.aead.decrypt(nonce, ciphertext, aad)
        except Exception:
            return None


def decode_packet_number(largest: int, truncated: int, pn_nbits: int) -> int:
    """RFC 9000 Appendix A.3: reconstruct a full packet number from its
    truncated encoding and the largest packet number received so far in
    that space (-1 if none)."""
    expected = largest + 1
    window = 1 << pn_nbits
    half = window // 2
    mask = window - 1
    candidate = (expected & ~mask) | truncated
    if candidate <= expected - half and candidate < (1 << 62) - window:
        return candidate + window
    if candidate > expected + half and candidate >= window:
        return candidate - window
    return candidate


def unprotect_and_open(packet: bytes, pn_offset: int, keys: QuicKeys, largest: int, long_header: bool,
                       next_keys: Optional[QuicKeys] = None) -> Optional[tuple[int, bytes, int, bool]]:
    """Remove header protection, rebuild the packet number, AEAD-open.
    `packet` is exactly one QUIC packet. For short headers, `next_keys` (the
    next key phase) is tried when the Key Phase bit differs from what
    `keys` expects -- the caller decides by passing them.

    Returns (packet_number, plaintext_payload, first_byte, used_next_keys)
    or None if the packet doesn't authenticate."""
    sample = packet[pn_offset + 4:pn_offset + 20]
    if len(sample) < 16:
        return None
    mask = keys.mask(sample)
    first = packet[0] ^ (mask[0] & (0x0F if long_header else 0x1F))
    pn_len = (first & 0x03) + 1
    if pn_offset + pn_len > len(packet):
        return None
    pn_bytes = bytes(b ^ m for b, m in zip(packet[pn_offset:pn_offset + pn_len], mask[1:1 + pn_len]))
    packet_number = decode_packet_number(largest, int.from_bytes(pn_bytes, "big"), 8 * pn_len)
    aad = bytes([first]) + packet[1:pn_offset] + pn_bytes
    ciphertext = packet[pn_offset + pn_len:]

    plaintext = keys.open(packet_number, ciphertext, aad)
    if plaintext is not None:
        return packet_number, plaintext, first, False
    if next_keys is not None:
        plaintext = next_keys.open(packet_number, ciphertext, aad)
        if plaintext is not None:
            return packet_number, plaintext, first, True
    return None


# ---------------------------------------------------------------------------
# packet framing
# ---------------------------------------------------------------------------

@dataclass
class LongHeader:
    packet_type: int
    dcid: bytes
    scid: bytes
    pn_offset: int   # offset of the protected packet number, relative to the packet start
    end: int         # offset just past this packet, relative to the DATAGRAM start


def parse_long_header(datagram: bytes, start: int) -> Optional[LongHeader]:
    """Visible fields of the QUIC v1 long-header packet at `start`."""
    pos = start
    if pos + 7 > len(datagram):
        return None
    first = datagram[pos]
    version = int.from_bytes(datagram[pos + 1:pos + 5], "big")
    if version != QUIC_VERSION_1:
        return None  # version negotiation or another QUIC version
    packet_type = (first >> 4) & 0x03
    pos += 5
    dcid_len = datagram[pos]
    dcid = datagram[pos + 1:pos + 1 + dcid_len]
    pos += 1 + dcid_len
    if pos >= len(datagram):
        return None
    scid_len = datagram[pos]
    scid = datagram[pos + 1:pos + 1 + scid_len]
    pos += 1 + scid_len
    if packet_type == LONG_RETRY:
        return LongHeader(packet_type, dcid, scid, 0, len(datagram))
    if packet_type == LONG_INITIAL:
        token = decode_varint(datagram, pos)
        if token is None:
            return None
        pos += token[1] + token[0]
    length = decode_varint(datagram, pos)
    if length is None:
        return None
    pos += length[1]
    end = pos + length[0]
    if end > len(datagram):
        return None
    return LongHeader(packet_type, dcid, scid, pos - start, end)


# ---------------------------------------------------------------------------
# frames
# ---------------------------------------------------------------------------

@dataclass
class FrameData:
    crypto: list[tuple[int, bytes]] = field(default_factory=list)
    streams: dict[int, list[tuple[int, bytes]]] = field(default_factory=dict)
    stream_fin: set = field(default_factory=set)


def _varints(payload: bytes, pos: int, count: int) -> Optional[tuple[list[int], int]]:
    values = []
    for _ in range(count):
        result = decode_varint(payload, pos)
        if result is None:
            return None
        values.append(result[0])
        pos += result[1]
    return values, pos


# frame type -> number of plain varint fields (frames with nothing else)
_VARINT_ONLY_FRAMES = {
    0x04: 3,  # RESET_STREAM: id, error, final size
    0x05: 2,  # STOP_SENDING: id, error
    0x10: 1,  # MAX_DATA
    0x11: 2,  # MAX_STREAM_DATA
    0x12: 1, 0x13: 1,  # MAX_STREAMS (bidi / uni)
    0x14: 1,  # DATA_BLOCKED
    0x15: 2,  # STREAM_DATA_BLOCKED
    0x16: 1, 0x17: 1,  # STREAMS_BLOCKED
    0x19: 1,  # RETIRE_CONNECTION_ID
}


def walk_frames(payload: bytes, out: FrameData) -> bool:
    """Collect CRYPTO and STREAM data from one decrypted packet payload into
    `out`. Returns False if the walk stopped early (truncated or unknown
    frame); the data gathered up to that point is kept."""
    pos = 0
    while pos < len(payload):
        frame_type = decode_varint(payload, pos)
        if frame_type is None:
            return False
        ftype, consumed = frame_type
        pos += consumed

        if ftype in (0x00, 0x01, 0x1E):          # PADDING, PING, HANDSHAKE_DONE
            continue
        if ftype in (0x02, 0x03):                # ACK, ACK_ECN
            fields = _varints(payload, pos, 4)
            if fields is None:
                return False
            (_largest, _delay, range_count, _first), pos = fields
            rest = _varints(payload, pos, 2 * range_count + (3 if ftype == 0x03 else 0))
            if rest is None:
                return False
            pos = rest[1]
            continue
        if ftype == 0x06:                        # CRYPTO
            fields = _varints(payload, pos, 2)
            if fields is None:
                return False
            (offset, length), pos = fields
            if pos + length > len(payload):
                return False
            out.crypto.append((offset, payload[pos:pos + length]))
            pos += length
            continue
        if ftype == 0x07:                        # NEW_TOKEN
            fields = _varints(payload, pos, 1)
            if fields is None:
                return False
            (length,), pos = fields
            pos += length
            continue
        if 0x08 <= ftype <= 0x0F:                # STREAM (OFF=0x04, LEN=0x02, FIN=0x01)
            fields = _varints(payload, pos, 1)
            if fields is None:
                return False
            (stream_id,), pos = fields
            offset = 0
            if ftype & 0x04:
                fields = _varints(payload, pos, 1)
                if fields is None:
                    return False
                (offset,), pos = fields
            if ftype & 0x02:
                fields = _varints(payload, pos, 1)
                if fields is None:
                    return False
                (length,), pos = fields
            else:
                length = len(payload) - pos
            if pos + length > len(payload):
                return False
            out.streams.setdefault(stream_id, []).append((offset, payload[pos:pos + length]))
            if ftype & 0x01:
                out.stream_fin.add(stream_id)
            pos += length
            continue
        if ftype in _VARINT_ONLY_FRAMES:
            fields = _varints(payload, pos, _VARINT_ONLY_FRAMES[ftype])
            if fields is None:
                return False
            pos = fields[1]
            continue
        if ftype == 0x18:                        # NEW_CONNECTION_ID
            fields = _varints(payload, pos, 2)
            if fields is None or fields[1] >= len(payload):
                return False
            pos = fields[1]
            pos += 1 + payload[pos] + 16         # length(1) + CID + reset token(16)
            continue
        if ftype in (0x1A, 0x1B):                # PATH_CHALLENGE / PATH_RESPONSE
            pos += 8
            continue
        if ftype in (0x1C, 0x1D):                # CONNECTION_CLOSE (transport / application)
            fields = _varints(payload, pos, 3 if ftype == 0x1C else 2)
            if fields is None:
                return False
            values, pos = fields
            pos += values[-1]
            continue
        if ftype == 0x30:                        # DATAGRAM without length: rest of packet
            return True
        if ftype == 0x31:                        # DATAGRAM with length
            fields = _varints(payload, pos, 1)
            if fields is None:
                return False
            pos = fields[1] + fields[0][0]
            continue
        return False                             # unknown / extension frame
    return pos == len(payload)


# ---------------------------------------------------------------------------
# flow-level entry point
# ---------------------------------------------------------------------------

@dataclass
class QuicDirectionPlaintext:
    handshake_crypto: list[tuple[int, bytes]] = field(default_factory=list)
    frames: FrameData = field(default_factory=FrameData)   # 0-RTT + 1-RTT frames
    packets_decrypted: int = 0
    packets_failed: int = 0
    key_updates: int = 0

    def stream(self, stream_id: int) -> bytes:
        """Contiguous bytes of one stream from offset 0 (stops at a gap)."""
        return join_crypto_chunks(self.frames.streams.get(stream_id, [])) or b""

    def stream_ids(self) -> list[int]:
        return sorted(self.frames.streams)


@dataclass
class DecryptedQUIC:
    cipher_suite: int
    client: QuicDirectionPlaintext
    server: QuicDirectionPlaintext
    alpn_selected: Optional[str] = None
    leaf_certificate_der: Optional[bytes] = None
    certificate_chain_der: Optional[list[bytes]] = None   # whole list, leaf first; None if not complete

    @property
    def ok(self) -> bool:
        return (self.client.packets_decrypted + self.server.packets_decrypted) > 0


def _decrypt_direction(datagrams: list[bytes], hs: Optional[QuicKeys], app: Optional[QuicKeys],
                       early: Optional[QuicKeys], short_dcid_len: int) -> QuicDirectionPlaintext:
    out = QuicDirectionPlaintext()
    hs_frames = FrameData()
    largest = {SPACE_HANDSHAKE: -1, SPACE_APP: -1}
    current_phase = 0
    current_app = app
    next_app = app.next_phase() if app is not None else None

    for datagram in datagrams:
        pos = 0
        while pos < len(datagram):
            first = datagram[pos]
            if first & 0x80:
                header = parse_long_header(datagram, pos)
                if header is None:
                    break
                packet = datagram[pos:header.end]
                pos = header.end
                if header.packet_type in (LONG_INITIAL, LONG_RETRY):
                    continue  # Initial: quic_fingerprint's job (public keys); Retry: not encrypted
                keys = hs if header.packet_type == LONG_HANDSHAKE else early
                space = SPACE_HANDSHAKE if header.packet_type == LONG_HANDSHAKE else SPACE_APP
                if keys is None:
                    out.packets_failed += 1
                    continue
                opened = unprotect_and_open(packet, header.pn_offset, keys, largest[space], long_header=True)
                if opened is None:
                    out.packets_failed += 1
                    continue
                packet_number, plaintext, _first, _ = opened
                largest[space] = max(largest[space], packet_number)
                out.packets_decrypted += 1
                walk_frames(plaintext, hs_frames if space == SPACE_HANDSHAKE else out.frames)
                continue

            if not first & 0x40:
                # Fixed bit clear: not a packet. Zero bytes after a
                # coalesced packet are legitimate datagram padding.
                break
            # short header: the rest of the datagram is one 1-RTT packet
            packet = datagram[pos:]
            pos = len(datagram)
            if current_app is None:
                out.packets_failed += 1
                continue
            pn_offset = 1 + short_dcid_len
            # Peek at the Key Phase bit to decide which keys to try first.
            sample = packet[pn_offset + 4:pn_offset + 20]
            if len(sample) < 16:
                out.packets_failed += 1
                continue
            phase = ((first ^ (current_app.mask(sample)[0] & 0x1F)) >> 2) & 0x01
            if phase == current_phase:
                opened = unprotect_and_open(packet, pn_offset, current_app, largest[SPACE_APP], long_header=False)
            else:
                opened = unprotect_and_open(packet, pn_offset, next_app, largest[SPACE_APP], long_header=False,
                                            next_keys=current_app)
                if opened is not None and not opened[3]:
                    # opened with next_app: the sender moved to the next phase
                    current_app, next_app = next_app, next_app.next_phase()
                    current_phase = phase
                    out.key_updates += 1
            if opened is None:
                out.packets_failed += 1
                continue
            packet_number, plaintext, _first, _ = opened
            largest[SPACE_APP] = max(largest[SPACE_APP], packet_number)
            out.packets_decrypted += 1
            walk_frames(plaintext, out.frames)

    out.handshake_crypto = hs_frames.crypto
    return out


def _cid_length(flow: Flow, direction: Direction) -> Optional[int]:
    """Length of the Source CID `direction` puts in its long headers."""
    for datagram in _udp_payloads(flow, direction):
        if datagram and datagram[0] & 0x80:
            header = parse_long_header(datagram, 0)
            if header is not None:
                return len(header.scid)
    return None


def decrypt_quic_flow(flow: Flow, keylog: Optional[KeyLog]) -> Optional[DecryptedQUIC]:
    """Decrypt one QUIC flow's Handshake / 0-RTT / 1-RTT packets with
    `keylog`. Returns None when the flow has no decryptable Initial
    ClientHello/ServerHello, the key log has nothing for it, or the suite
    isn't a QUIC suite. `ok == False` means keys were found but no packet
    authenticated."""
    if keylog is None or not len(keylog):
        return None
    client_hello = extract_quic_client_hello(flow)
    server_hello = extract_quic_server_hello(flow)
    if client_hello is None or server_hello is None or len(client_hello.random) != 32:
        return None
    suite = QUIC_SUITES.get(server_hello.cipher_suite)
    if suite is None:
        return None
    labels = ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
              "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "CLIENT_EARLY_TRAFFIC_SECRET")
    secrets = {label: keylog.get(label, client_hello.random) for label in labels}
    if not any(secrets.values()):
        return None
    hash_fn, key_len, kind = suite

    def keys(label: str) -> Optional[QuicKeys]:
        secret = secrets[label]
        return QuicKeys(secret, hash_fn, key_len, kind) if secret else None

    client_cid_len = _cid_length(flow, Direction.ORIGINATOR) or 0
    server_cid_len = _cid_length(flow, Direction.RESPONDER) or 0
    client = _decrypt_direction(_udp_payloads(flow, Direction.ORIGINATOR), keys("CLIENT_HANDSHAKE_TRAFFIC_SECRET"),
                                keys("CLIENT_TRAFFIC_SECRET_0"), keys("CLIENT_EARLY_TRAFFIC_SECRET"),
                                short_dcid_len=server_cid_len)
    server = _decrypt_direction(_udp_payloads(flow, Direction.RESPONDER), keys("SERVER_HANDSHAKE_TRAFFIC_SECRET"),
                                keys("SERVER_TRAFFIC_SECRET_0"), None, short_dcid_len=client_cid_len)

    result = DecryptedQUIC(server_hello.cipher_suite, client, server)
    server_handshake = join_crypto_chunks(server.handshake_crypto) or b""
    messages = frame_handshake_messages(server_handshake, (3, 3))
    for message in messages:
        if message.msg_type == HS_ENCRYPTED_EXTENSIONS and result.alpn_selected is None:
            result.alpn_selected = _parse_encrypted_extensions_alpn(message.body)
    result.leaf_certificate_der = tls13_leaf_certificate_from_messages(messages)
    result.certificate_chain_der = tls13_certificate_list_from_messages(messages)
    return result


__all__ = ["DecryptedQUIC", "QuicKeys", "decode_packet_number", "decrypt_quic_flow", "parse_long_header",
           "unprotect_and_open", "walk_frames"]
