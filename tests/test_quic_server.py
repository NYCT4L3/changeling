"""
QUIC server-side Initial decryption (ServerHello -> JA4S "q..." and the
server-side consistency checks on QUIC flows), plus multi-packet CRYPTO
reassembly and Retry handling.

The RFC 9001 Appendix A vectors are independent of our code: the keys are
printed in the RFC, and the protected server Initial in A.3 only
authenticates under AES-GCM if every derivation step is right.
"""

import struct

from scapy.layers.inet import IP, UDP
from scapy.packet import Raw

from crosslayer.detection.consistency import check_server_choice_within_client_offer
from crosslayer.fingerprinting.bundle import build_flow_fingerprint
from crosslayer.fingerprinting.quic_crypto import derive_initial_secrets, derive_packet_protection_keys
from crosslayer.fingerprinting.quic_fingerprint import (
    crypto_frame_chunks,
    decrypt_quic_initial,
    extract_quic_client_hello,
    extract_quic_ja4s,
    extract_quic_server_hello,
    join_crypto_chunks,
)
from crosslayer.fingerprinting.tls_parser import parse_server_hello
from tests.test_quic_fingerprint import (
    _apply_header_protection,
    _build_fake_client_hello_handshake_bytes,
    _crypto_frame,
    _encode_varint,
    _make_flow,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RFC_DCID = bytes.fromhex("8394c8f03e515708")

# RFC 9001 Appendix A.3: the server's protected Initial packet (ACK + CRYPTO(ServerHello)).
RFC_SERVER_INITIAL = bytes.fromhex(
    "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede"
    "4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06ed"
    "bb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee"
)
RFC_SERVER_INITIAL_PLAINTEXT = bytes.fromhex(
    "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00"
    "330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304"
)

CLIENT = ("10.0.0.5", 51234)
SERVER = ("93.184.216.34", 443)


# ---------------------------------------------------------------------------
# RFC 9001 Appendix A
# ---------------------------------------------------------------------------

def test_rfc9001_a1_initial_keys():
    client_secret, server_secret = derive_initial_secrets(RFC_DCID)
    assert [k.hex() for k in derive_packet_protection_keys(client_secret)] == [
        "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"]
    assert [k.hex() for k in derive_packet_protection_keys(server_secret)] == [
        "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314"]


def test_rfc9001_a3_server_initial_decrypts_with_client_dcid():
    assert decrypt_quic_initial(RFC_SERVER_INITIAL, keys_dcid=RFC_DCID, server=True) == RFC_SERVER_INITIAL_PLAINTEXT


def test_server_initial_does_not_open_with_its_own_dcid_or_client_keys():
    # Keys come from the CLIENT's DCID; the packet's own DCID is the client's SCID.
    assert decrypt_quic_initial(RFC_SERVER_INITIAL, server=True) is None
    assert decrypt_quic_initial(RFC_SERVER_INITIAL, keys_dcid=RFC_DCID, server=False) is None


def test_rfc9001_a3_ack_frame_is_skipped_to_reach_server_hello():
    chunks = crypto_frame_chunks(RFC_SERVER_INITIAL_PLAINTEXT)
    assert len(chunks) == 1 and chunks[0][0] == 0
    hello = parse_server_hello(bytes([0x16, 3, 1]) + len(chunks[0][1]).to_bytes(2, "big") + chunks[0][1])
    assert hello is not None
    assert hello.cipher_suite == 0x1301
    assert hello.supported_version == 0x0304


# ---------------------------------------------------------------------------
# CRYPTO chunk joining
# ---------------------------------------------------------------------------

def test_join_crypto_chunks_handles_reorder_overlap_and_gaps():
    assert join_crypto_chunks([(5, b"world"), (0, b"hello")]) == b"helloworld"
    assert join_crypto_chunks([(0, b"hello"), (3, b"loXYZ")]) == b"helloXYZ"   # retransmitted overlap
    assert join_crypto_chunks([(0, b"ab"), (10, b"zz")]) == b"ab"              # gap stops the stream
    assert join_crypto_chunks([(4, b"late")]) is None                         # offset 0 never seen


# ---------------------------------------------------------------------------
# synthetic flows (test-only encryptor, mirrors test_quic_fingerprint)
# ---------------------------------------------------------------------------

def _initial(keys_dcid: bytes, packet_dcid: bytes, frames: bytes, server: bool, pn: int = 0,
             scid: bytes = b"") -> bytes:
    client_secret, server_secret = derive_initial_secrets(keys_dcid)
    key, iv, hp = derive_packet_protection_keys(server_secret if server else client_secret)
    frames = frames + bytes(max(0, 40 - len(frames)))  # enough bytes for the header-protection sample
    pn_bytes = pn.to_bytes(1, "big")
    first = 0xC0
    length_value = 1 + len(frames) + 16
    header = (bytes([first]) + struct.pack("!I", 1) + bytes([len(packet_dcid)]) + packet_dcid
              + bytes([len(scid)]) + scid + b"\x00" + bytes([0x40 | (length_value >> 8), length_value & 0xFF]))
    nonce = bytes(a ^ b for a, b in zip(iv, (0).to_bytes(11, "big") + pn_bytes))
    ciphertext = AESGCM(key).encrypt(nonce, frames, header + pn_bytes)
    protected_first, protected_pn = _apply_header_protection(first, pn_bytes, ciphertext[3:19], hp)
    return bytes([protected_first]) + header[1:] + protected_pn + ciphertext


def _server_hello_bytes(cipher: int = 0x1301, version: int = 0x0304, extra_ext: int = None) -> bytes:
    exts = struct.pack("!HHH", 0x002B, 2, version)
    if extra_ext is not None:
        exts += struct.pack("!HH", extra_ext, 0)
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", cipher) + b"\x00" + struct.pack("!H", len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def _client_hello_bytes() -> bytes:
    """A ClientHello offering TLS 1.3 (supported_versions) plus SNI."""
    base = _build_fake_client_hello_handshake_bytes("example.com", [0x1301, 0x1302])
    body = base[4:]
    sv = struct.pack("!HHB", 0x002B, 3, 2) + struct.pack("!H", 0x0304)
    # Append supported_versions to the extensions block, whose 2-byte length
    # follows legacy_version, random, session_id, cipher list, compression.
    pos = 2 + 32 + 1
    pos += 2 + struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 1 + body[pos]
    exts = body[pos + 2:] + sv
    body = body[:pos] + struct.pack("!H", len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def _flow(datagrams: list[tuple[str, bytes]]):
    flow = _make_flow(src_ip=CLIENT[0], src_port=CLIENT[1])
    for side, payload in datagrams:
        src, dst = (CLIENT, SERVER) if side == "c" else (SERVER, CLIENT)
        flow.packets.append(IP(src=src[0], dst=dst[0], ttl=57) / UDP(sport=src[1], dport=dst[1]) / Raw(load=payload))
    return flow


DCID = b"\xaa" * 8
CLIENT_SCID = b"\xcc" * 4
ACK_FRAME = b"\x02\x00\x00\x00\x00"


def test_quic_flow_gets_server_hello_ja4s_and_server_check():
    flow = _flow([
        ("c", _initial(DCID, DCID, _crypto_frame(0, _client_hello_bytes()), server=False, scid=CLIENT_SCID)),
        ("s", _initial(DCID, CLIENT_SCID, ACK_FRAME + _crypto_frame(0, _server_hello_bytes()), server=True)),
    ])
    assert extract_quic_server_hello(flow).cipher_suite == 0x1301
    ja4s = extract_quic_ja4s(flow)
    assert ja4s.startswith("q1301")

    bundle = build_flow_fingerprint(flow)
    assert bundle.ja4q and bundle.ja4s == ja4s
    assert bundle.server_cipher_suite == 0x1301 and bundle.server_selected_version == 0x0304
    result = check_server_choice_within_client_offer(bundle)
    assert result.applicable and result.passed


def test_quic_server_choosing_unoffered_cipher_fails_server_check():
    # Regression: before, QUIC flows never had a ServerHello, so this relay
    # signature was invisible on QUIC.
    flow = _flow([
        ("c", _initial(DCID, DCID, _crypto_frame(0, _client_hello_bytes()), server=False, scid=CLIENT_SCID)),
        ("s", _initial(DCID, CLIENT_SCID, ACK_FRAME + _crypto_frame(0, _server_hello_bytes(cipher=0x1303)), server=True)),
    ])
    result = check_server_choice_within_client_offer(build_flow_fingerprint(flow))
    assert result.applicable and not result.passed


def test_client_hello_split_across_two_initial_packets_is_joined():
    hello = _client_hello_bytes()
    half = len(hello) // 2
    flow = _flow([
        # second half arrives first, as Chrome sometimes sends them
        ("c", _initial(DCID, DCID, _crypto_frame(half, hello[half:]), server=False, pn=1)),
        ("c", _initial(DCID, DCID, b"\x01" + _crypto_frame(0, hello[:half]), server=False, pn=0)),
    ])
    client_hello = extract_quic_client_hello(flow)
    assert client_hello is not None and client_hello.sni == "example.com"


def test_retry_uses_the_new_dcid_for_both_directions():
    retry_dcid = b"\xbb" * 8
    flow = _flow([
        ("c", _initial(DCID, DCID, _crypto_frame(0, _client_hello_bytes()), server=False)),
        # (Retry packet itself omitted: it isn't an Initial)
        ("c", _initial(retry_dcid, retry_dcid, _crypto_frame(0, _client_hello_bytes()), server=False)),
        ("s", _initial(retry_dcid, CLIENT_SCID, ACK_FRAME + _crypto_frame(0, _server_hello_bytes()), server=True)),
    ])
    assert extract_quic_server_hello(flow) is not None


def test_ack_ecn_frame_with_ranges_is_skipped():
    # type 0x03, largest=10, delay=0, range_count=1, first_range=2, gap=1, len=3, ECN x3
    ack = b"\x03" + b"".join(_encode_varint(v) for v in (10, 0, 1, 2, 1, 3, 0, 0, 0))
    chunks = crypto_frame_chunks(ack + _crypto_frame(0, b"hi"))
    assert chunks == [(0, b"hi")]
