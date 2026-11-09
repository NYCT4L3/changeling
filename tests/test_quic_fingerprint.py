"""
Tests for QUIC Initial-packet parsing, decryption, and JA4Q extraction.

Unlike JA4T/JA4/JA4S (validated against FoxIO's published example strings),
there is no published JA4Q test vector available, so these tests build their
own synthetic QUIC Initial packets and round-trip them through the real
production decrypt/parse pipeline: a test-only `_build_quic_initial_packet`
helper encrypts and header-protects a crafted plaintext using the SAME
production key-derivation functions under test (derive_initial_secrets,
derive_packet_protection_keys) -- so the key derivation itself is exercised
end-to-end, not bypassed -- while the encryption/protection-APPLICATION step
exists only in this test file, since production code only ever needs to
decrypt, never encrypt.
"""

import struct
from datetime import datetime

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from scapy.layers.inet import IP, UDP
from scapy.packet import Raw

from changeling.fingerprinting.quic_crypto import (
    derive_initial_secrets,
    derive_packet_protection_keys,
    hkdf_expand_label,
    hkdf_extract,
)
from changeling.fingerprinting.quic_fingerprint import (
    extract_crypto_frame_data,
    extract_ja4q,
    extract_quic_client_hello,
    find_quic_initial_packet,
)
from changeling.fingerprinting.quic_parser import decode_varint, looks_like_quic_initial, parse_quic_initial_header
from changeling.models.flow import Flow, Protocol


def _make_flow(src_ip: str, src_port: int, dst_ip: str = "93.184.216.34", dst_port: int = 443) -> Flow:
    """Builds a minimal real Flow (matching the project's actual flow.py
    constructor) for a QUIC/UDP flow originating from (src_ip, src_port)."""
    now = datetime.now()
    return Flow(
        flow_id="test-quic-flow",
        protocol=Protocol.UDP,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        first_seen=now,
        last_seen=now,
    )


# ---------------------------------------------------------------------------
# varint decoding
# ---------------------------------------------------------------------------

def test_decode_varint_1_byte():
    # top 2 bits 00 -> 1-byte length, value fits in remaining 6 bits
    assert decode_varint(bytes([0x25]), 0) == (0x25, 1)


def test_decode_varint_2_byte():
    # top 2 bits 01 -> 2-byte length
    data = bytes([0x7B, 0xBD])
    value = ((0x7B & 0x3F) << 8) | 0xBD
    assert decode_varint(data, 0) == (value, 2)


def test_decode_varint_4_byte():
    data = bytes([0x9D, 0x7F, 0x3E, 0x7D])
    value = ((0x9D & 0x3F) << 24) | (0x7F << 16) | (0x3E << 8) | 0x7D
    assert decode_varint(data, 0) == (value, 4)


def test_decode_varint_returns_none_when_truncated():
    assert decode_varint(bytes([0xC0]), 0) is None  # claims 8 bytes, has 1


# ---------------------------------------------------------------------------
# header pre-check / parsing (all on hand-built plaintext headers -- no
# crypto involved yet)
# ---------------------------------------------------------------------------

def _build_plaintext_header(dcid: bytes, scid: bytes, token: bytes, length: int, first_byte: int = 0xC3) -> bytes:
    """Builds a QUIC v1 long header up through the Length field -- no packet
    number or payload, since header parsing doesn't touch those."""
    out = bytes([first_byte])
    out += struct.pack("!I", 0x00000001)
    out += bytes([len(dcid)]) + dcid
    out += bytes([len(scid)]) + scid
    out += bytes([len(token)]) + token  # token < 64 bytes -> 1-byte varint
    out += bytes([0x40 | (length >> 8), length & 0xFF])  # 2-byte varint length
    return out


def test_looks_like_quic_initial_accepts_well_formed_header():
    header = _build_plaintext_header(b"\x01\x02\x03\x04\x05\x06\x07\x08", b"", b"", 100)
    assert looks_like_quic_initial(header) is True


def test_looks_like_quic_initial_rejects_short_header_packet():
    # bit7 (long header form) cleared -> this is a short-header packet
    assert looks_like_quic_initial(bytes([0x43, 0, 0, 0, 1, 0, 0, 0])) is False


def test_looks_like_quic_initial_rejects_non_v1_version():
    header = bytearray(_build_plaintext_header(b"\x01\x02\x03\x04", b"", b"", 50))
    header[1:5] = struct.pack("!I", 0x6b3343cf)  # an actual QUIC v2 version number
    assert looks_like_quic_initial(bytes(header)) is False


def test_looks_like_quic_initial_rejects_non_initial_long_packet_type():
    # bits 5-4 = 01 -> 0-RTT, not Initial
    header = bytearray(_build_plaintext_header(b"\x01\x02\x03\x04", b"", b"", 50))
    header[0] = 0xD3  # 1101 0011: long header, fixed bit, type=01 (0-RTT)
    assert looks_like_quic_initial(bytes(header)) is False


def test_parse_quic_initial_header_extracts_dcid_scid_token_length():
    dcid = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"
    scid = b"\x99\x88"
    token = b"\x01\x02\x03"
    header_bytes = _build_plaintext_header(dcid, scid, token, 321)

    header = parse_quic_initial_header(header_bytes)

    assert header is not None
    assert header.version == 0x00000001
    assert header.dcid == dcid
    assert header.scid == scid
    assert header.token == token
    assert header.length == 321
    assert header.header_end == len(header_bytes)  # packet number starts right after


def test_parse_quic_initial_header_rejects_non_initial_packet():
    assert parse_quic_initial_header(bytes([0x00] * 10)) is None


# ---------------------------------------------------------------------------
# key derivation sanity checks
# ---------------------------------------------------------------------------

def test_derive_initial_secrets_is_deterministic_for_same_dcid():
    dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08"
    a = derive_initial_secrets(dcid)
    b = derive_initial_secrets(dcid)
    assert a == b


def test_derive_initial_secrets_differs_for_different_dcids():
    client_a, _ = derive_initial_secrets(b"\x01" * 8)
    client_b, _ = derive_initial_secrets(b"\x02" * 8)
    assert client_a != client_b


def test_derive_initial_secrets_client_and_server_differ():
    dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08"
    client_secret, server_secret = derive_initial_secrets(dcid)
    assert client_secret != server_secret
    assert len(client_secret) == 32
    assert len(server_secret) == 32


def test_derive_packet_protection_keys_produces_correct_lengths():
    dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08"
    client_secret, _ = derive_initial_secrets(dcid)
    key, iv, hp = derive_packet_protection_keys(client_secret)
    assert len(key) == 16   # AES-128 key
    assert len(iv) == 12    # GCM nonce base
    assert len(hp) == 16    # AES-128 header-protection key


def test_hkdf_expand_label_output_is_deterministic():
    secret = b"\x00" * 32
    assert hkdf_expand_label(secret, "quic key", 16) == hkdf_expand_label(secret, "quic key", 16)


def test_hkdf_expand_label_differs_per_label():
    secret = b"\x00" * 32
    assert hkdf_expand_label(secret, "quic key", 16) != hkdf_expand_label(secret, "quic iv", 12).ljust(16, b"\x00")


# ---------------------------------------------------------------------------
# full round trip: build a real encrypted+protected Initial packet (test-only
# helper, mirrors what a real QUIC client would send) and confirm our
# PRODUCTION decrypt/parse pipeline recovers the original ClientHello.
# ---------------------------------------------------------------------------

def _encode_varint(value: int) -> bytes:
    """Test-only inverse of quic_parser.decode_varint: picks the smallest of
    the four QUIC varint encodings (1/2/4/8 bytes) that fits `value`, and sets
    the 2-bit length-selector in the top bits of the first byte. A naive
    single raw byte only works by accident for values < 64 (0b00xxxxxx) --
    anything with either of the top 2 bits set gets misread by decode_varint
    as the start of a longer encoding, which is exactly the bug this helper
    exists to avoid."""
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return bytes([0x40 | (value >> 8), value & 0xFF])
    if value < 0x40000000:
        return struct.pack("!I", 0x80000000 | value)
    return struct.pack("!Q", 0xC000000000000000 | value)


def _crypto_frame(offset: int, data: bytes) -> bytes:
    """Builds one CRYPTO frame (type 0x06, properly varint-encoded offset and
    length fields, RFC 9000 Section 19.6)."""
    return bytes([0x06]) + _encode_varint(offset) + _encode_varint(len(data)) + data


def _apply_header_protection(first_byte: int, pn_bytes: bytes, sample: bytes, hp_key: bytes) -> tuple[int, bytes]:
    encryptor = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()
    protected_first_byte = first_byte ^ (mask[0] & 0x0F)
    protected_pn = bytes(b ^ m for b, m in zip(pn_bytes, mask[1:1 + len(pn_bytes)]))
    return protected_first_byte, protected_pn


def _build_quic_initial_packet(dcid: bytes, crypto_data: bytes, min_payload_len: int = 1200) -> bytes:
    """Builds a complete, real, encrypted+protected QUIC v1 Initial packet
    carrying `crypto_data` as a single CRYPTO frame at offset 0, padded to
    looking like a real client Initial (RFC 9000 requires Initial datagrams
    be padded to at least 1200 bytes -- we pad the PLAINTEXT frames, which is
    what a real client does, so the decrypted length check behaves exactly
    like it would on real traffic)."""
    client_secret, _ = derive_initial_secrets(dcid)
    key, iv, hp = derive_packet_protection_keys(client_secret)

    frame = _crypto_frame(0, crypto_data)
    padding_needed = max(0, min_payload_len - len(frame) - 16)  # leave room for the GCM tag
    plaintext_payload = frame + bytes(padding_needed)  # PADDING frames are just 0x00 bytes

    packet_number = 2
    pn_length = 1
    pn_bytes = packet_number.to_bytes(pn_length, "big")

    unprotected_first_byte = 0xC0 | (pn_length - 1)  # long header, fixed bit, Initial type=00

    scid = b""
    token = b""
    length_value = pn_length + len(plaintext_payload) + 16  # + GCM tag
    header = (
        bytes([unprotected_first_byte])
        + struct.pack("!I", 0x00000001)
        + bytes([len(dcid)]) + dcid
        + bytes([len(scid)]) + scid
        + bytes([len(token)]) + token
        + bytes([0x40 | (length_value >> 8), length_value & 0xFF])  # 2-byte varint
    )
    header_with_real_pn = header + pn_bytes

    nonce = bytes(a ^ b for a, b in zip(iv, (0).to_bytes(len(iv) - pn_length, "big") + pn_bytes))
    ciphertext = AESGCM(key).encrypt(nonce, plaintext_payload, header_with_real_pn)

    # RFC 9001 5.4.2: the sample starts 4 bytes after where the packet-number
    # FIELD BEGINS (not 4 bytes into the ciphertext) -- those only coincide
    # when pn_length happens to be 4. With our 1-byte packet number, the
    # ciphertext starts 1 byte after the pn field begins, so the sample is
    # (4 - pn_length) bytes into the ciphertext, not at its very start.
    sample_offset_in_ciphertext = 4 - pn_length
    sample = ciphertext[sample_offset_in_ciphertext:sample_offset_in_ciphertext + 16]
    protected_first_byte, protected_pn = _apply_header_protection(unprotected_first_byte, pn_bytes, sample, hp)

    return bytes([protected_first_byte]) + header[1:] + protected_pn + ciphertext


def _build_fake_client_hello_handshake_bytes(sni: str, cipher_suites: list[int]) -> bytes:
    """Builds a minimal, valid TLS Handshake(ClientHello) message body --
    exactly what a CRYPTO frame carries -- with a given SNI and cipher list,
    no extensions beyond server_name. Just enough for extract_ja4q to work
    with, not a fully realistic ClientHello."""
    legacy_version = b"\x03\x03"
    random_bytes = b"\x00" * 32
    session_id = b""
    cipher_bytes = b"".join(struct.pack("!H", c) for c in cipher_suites)
    compression = b"\x00"

    sni_bytes = sni.encode("ascii")
    server_name_entry = bytes([0]) + struct.pack("!H", len(sni_bytes)) + sni_bytes
    server_name_list = struct.pack("!H", len(server_name_entry)) + server_name_entry
    sni_extension = struct.pack("!HH", 0x0000, len(server_name_list)) + server_name_list

    extensions = sni_extension
    body = (
        legacy_version
        + random_bytes
        + bytes([len(session_id)]) + session_id
        + struct.pack("!H", len(cipher_bytes)) + cipher_bytes
        + bytes([len(compression)]) + compression
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = bytes([0x01]) + len(body).to_bytes(3, "big") + body  # 0x01 = ClientHello
    return handshake


def test_build_and_decrypt_round_trip_recovers_plaintext():
    from changeling.fingerprinting.quic_fingerprint import decrypt_quic_initial

    dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08"
    crypto_data = _build_fake_client_hello_handshake_bytes("example.com", [0x1301, 0x1302])
    packet = _build_quic_initial_packet(dcid, crypto_data, min_payload_len=0)

    plaintext = decrypt_quic_initial(packet)

    assert plaintext is not None
    recovered = extract_crypto_frame_data(plaintext)
    assert recovered == crypto_data


def test_extract_crypto_frame_data_skips_padding_frames():
    data = bytes([0x00, 0x00, 0x00]) + _crypto_frame(0, b"hello") + bytes([0x00, 0x00])
    assert extract_crypto_frame_data(data) == b"hello"


def test_extract_crypto_frame_data_returns_none_with_no_crypto_frame():
    assert extract_crypto_frame_data(bytes([0x00, 0x00, 0x01])) is None


def _flow_with_quic_initial(dcid: bytes, crypto_data: bytes) -> Flow:
    flow = _make_flow(src_ip="10.0.0.5", src_port=51234)
    packet_bytes = _build_quic_initial_packet(dcid, crypto_data, min_payload_len=0)
    scapy_packet = (
        IP(src="10.0.0.5", dst="93.184.216.34")
        / UDP(sport=51234, dport=443)
        / Raw(load=packet_bytes)
    )
    # Appending directly to the list mirrors what flow_manager.py's add_packet
    # does for our purposes here (quic_fingerprint.py only ever reads
    # flow.packets and calls flow.direction_of() -- it doesn't touch the
    # byte/packet counters that the real add_packet() also updates).
    flow.packets.append(scapy_packet)
    return flow


def test_find_quic_initial_packet_locates_originator_datagram():
    dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    crypto_data = _build_fake_client_hello_handshake_bytes("example.com", [0x1301])
    flow = _flow_with_quic_initial(dcid, crypto_data)

    found = find_quic_initial_packet(flow)

    assert found is not None
    assert looks_like_quic_initial(found)


def test_extract_quic_client_hello_recovers_sni_and_ciphers():
    dcid = b"\xde\xad\xbe\xef\x01\x02\x03\x04"
    crypto_data = _build_fake_client_hello_handshake_bytes("spoof-target.example", [0x1301, 0x1303])
    flow = _flow_with_quic_initial(dcid, crypto_data)

    client_hello = extract_quic_client_hello(flow)

    assert client_hello is not None
    assert client_hello.sni == "spoof-target.example"
    assert client_hello.cipher_suites == [0x1301, 0x1303]


def test_extract_ja4q_has_q_prefix():
    dcid = b"\x11" * 8
    crypto_data = _build_fake_client_hello_handshake_bytes("example.com", [0x1301, 0x1302, 0x1303])
    flow = _flow_with_quic_initial(dcid, crypto_data)

    ja4q = extract_ja4q(flow)

    assert ja4q is not None
    assert ja4q.startswith("q")
    assert ja4q.count("_") == 2  # a_b_c structure, same as JA4


def test_extract_ja4q_differs_when_cipher_suites_differ():
    dcid = b"\x22" * 8
    flow_a = _flow_with_quic_initial(dcid, _build_fake_client_hello_handshake_bytes("example.com", [0x1301, 0x1302]))
    flow_b = _flow_with_quic_initial(dcid, _build_fake_client_hello_handshake_bytes("example.com", [0x1303]))

    assert extract_ja4q(flow_a) != extract_ja4q(flow_b)


def test_extract_ja4q_returns_none_for_non_quic_flow():
    flow = _make_flow(src_ip="10.0.0.5", src_port=51234, dst_ip="1.2.3.4", dst_port=53)
    scapy_packet = IP(src="10.0.0.5", dst="1.2.3.4") / UDP(sport=51234, dport=53) / Raw(load=b"not quic at all")
    flow.packets.append(scapy_packet)

    assert extract_ja4q(flow) is None
    