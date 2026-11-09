"""
QUIC Handshake / 1-RTT decryption with a key log, HTTP/3 + QPACK, pcapng
embedded secrets and TLS 1.3 CompressedCertificate.

Independent vectors: RFC 9001 Appendix A.5 (ChaCha20-Poly1305 short-header
packet, keys and key-update secret printed in the RFC), RFC 9000 Appendix A.3
(packet-number decoding example), and a REAL Chrome 107 <-> Cloudflare
capture from FoxIO's repository with its TLS secrets embedded in the pcapng.
"""

import hashlib
import zlib
from datetime import datetime

import pytest
from hpack.huffman import HuffmanEncoder
from hpack.huffman_constants import REQUEST_CODES, REQUEST_CODES_LENGTH
from scapy.layers.inet import IP, UDP
from scapy.packet import Raw

from changeling.capture.flow_manager import create_flows
from changeling.capture.traffic_capture import load_pcap
from changeling.detection.consistency import (
    check_alpn_matches_observed_http_version,
    check_certificate_cn_matches_requested_host,
    run_all_checks,
)
from changeling.fingerprinting.bundle import build_flow_fingerprint, build_flow_fingerprints
from changeling.fingerprinting.http3_parser import STATIC_TABLE, decode_field_section, first_request_headers, parse_encoder_stream
from changeling.fingerprinting.quic_decrypt import (
    FrameData,
    QuicKeys,
    _decrypt_direction,
    decode_packet_number,
    decrypt_quic_flow,
    unprotect_and_open,
    walk_frames,
)
from changeling.fingerprinting.tls_decrypt import (
    _decompress_certificate,
    read_pcapng_secrets,
    resolve_keylog,
)
from changeling.models.flow_fingerprint import FlowFingerprint
from tests.test_foxio_vectors import DATA

CHROME_QUIC = DATA / "pcap" / "chrome-cloudflare-quic-with-secrets.pcapng"


# ---------------------------------------------------------------------------
# RFC vectors
# ---------------------------------------------------------------------------

RFC9001_A5_SECRET = bytes.fromhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")


def test_rfc9000_a3_packet_number_decoding():
    assert decode_packet_number(0xA82F30EA, 0x9B32, 16) == 0xA82F9B32


def test_rfc9001_a5_chacha20_keys_and_key_update_secret():
    keys = QuicKeys(RFC9001_A5_SECRET, hashlib.sha256, 32, "chacha")
    assert keys.key.hex() == "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"
    assert keys.iv.hex() == "e0459b3474bdd0e44a41c144"
    assert keys.hp.hex() == "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"
    assert keys.next_phase().secret.hex() == "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"
    assert keys.next_phase().hp == keys.hp   # header protection key survives a key update


def test_rfc9001_a5_short_header_packet_decrypts():
    keys = QuicKeys(RFC9001_A5_SECRET, hashlib.sha256, 32, "chacha")
    packet = bytes.fromhex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
    packet_number, plaintext, first, _ = unprotect_and_open(packet, 1, keys, 654360563, long_header=False)
    assert packet_number == 654360564
    assert plaintext == b"\x01"   # a single PING frame
    assert first == 0x42


# ---------------------------------------------------------------------------
# real capture: Chrome 107 <-> Cloudflare, HTTP/3, secrets embedded in pcapng
# ---------------------------------------------------------------------------

def _chrome_quic():
    keylog, embedded = resolve_keylog(CHROME_QUIC)
    flows = list(create_flows(load_pcap(str(CHROME_QUIC))).values())
    return keylog, embedded, flows


def test_pcapng_embedded_secrets_are_read():
    text = read_pcapng_secrets(CHROME_QUIC)
    assert text is not None and "CLIENT_TRAFFIC_SECRET_0" in text
    assert read_pcapng_secrets(DATA / "pcap" / "tls12.pcap") is None        # plain pcap
    assert read_pcapng_secrets(DATA / "pcap" / "latest.pcapng") is None     # pcapng without DSB
    _keylog, embedded, _flows = _chrome_quic()
    assert embedded == 10


def test_real_chrome_quic_flow_decrypts_and_http3_request_is_read():
    keylog, _embedded, flows = _chrome_quic()
    quic = next(f for f in flows if f.protocol.value == "udp")
    decrypted = decrypt_quic_flow(quic, keylog)
    assert decrypted.ok and decrypted.alpn_selected == "h3"
    assert decrypted.client.packets_failed == 0 and decrypted.server.packets_failed == 0

    streams = {sid: decrypted.client.stream(sid) for sid in decrypted.client.stream_ids()}
    server_streams = {sid: decrypted.server.stream(sid) for sid in decrypted.server.stream_ids()}
    headers = first_request_headers(streams, server_streams)
    assert headers[:4] == [(":method", "GET"), (":authority", "cloudflare-quic.com"), (":scheme", "https"), (":path", "/")]
    assert dict(headers)["user-agent"].startswith("Mozilla/5.0 (Macintosh")


def test_real_chrome_quic_bundle_runs_the_http_layer_checks():
    keylog, _embedded, flows = _chrome_quic()
    bundles = {b.protocol: b for b in build_flow_fingerprints(flows, keylog)}
    quic = bundles["udp"]
    assert quic.decrypted and quic.http_version_family == "http3" and quic.alpn_selected == "h3"
    assert quic.http_host_header == "cloudflare-quic.com" == quic.sni
    assert quic.ja4h.startswith("ge30nn14enus_")       # HTTP/3 -> version "30"
    assert quic.ja4s == "q130200_1301_234ea6891581"    # FoxIO's value
    applicable = {r.check_name: r for r in run_all_checks(quic) if r.applicable}
    for name in ("alpn_matches_observed_http_version", "sni_matches_host_header",
                 "tls_version_consistent_with_claimed_browser", "server_choice_within_client_offer"):
        assert name in applicable and applicable[name].passed, name

    # Without the key log the same QUIC flow can't be judged on those layers.
    plain = build_flow_fingerprint(next(f for f in flows if f.protocol.value == "udp"))
    assert not plain.decrypted and plain.http_host_header is None
    assert not check_alpn_matches_observed_http_version(plain).applicable


def test_tcp_http2_flow_in_same_capture_matches_foxio_ja4h():
    keylog, _embedded, flows = _chrome_quic()
    tcp = build_flow_fingerprint(next(f for f in flows if f.protocol.value == "tcp"), keylog)
    assert tcp.ja4h == "ge20nn12enus_60f823d07c94_000000000000_000000000000"   # FoxIO reference output


# ---------------------------------------------------------------------------
# ALPN check honesty for QUIC
# ---------------------------------------------------------------------------

def test_http3_label_alone_is_not_an_observation():
    now = datetime.now()
    undecrypted = FlowFingerprint(flow_id="q", protocol="udp", captured_at=now, alpn_selected="h3",
                                  http_version_family="http3")
    assert not check_alpn_matches_observed_http_version(undecrypted).applicable
    mismatch = FlowFingerprint(flow_id="q", protocol="udp", captured_at=now, alpn_selected="h2",
                               http_version_family="http3", decrypted=True)
    result = check_alpn_matches_observed_http_version(mismatch)
    assert result.applicable and not result.passed


# ---------------------------------------------------------------------------
# key update, frames
# ---------------------------------------------------------------------------

def _protect_short(keys: QuicKeys, dcid: bytes, packet_number: int, payload: bytes, key_phase: int) -> bytes:
    """Test-only encryptor for a 1-RTT packet (2-byte packet number)."""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: F401 (keys.aead used)
    pn_bytes = (packet_number & 0xFFFF).to_bytes(2, "big")
    first = 0x40 | (key_phase << 2) | 0x01
    header = bytes([first]) + dcid + pn_bytes
    payload = payload + b"\x00" * max(0, 20 - len(payload))     # room for the sample
    nonce = bytes(a ^ b for a, b in zip(keys.iv, packet_number.to_bytes(12, "big")))
    ciphertext = keys.aead.encrypt(nonce, payload, header)
    pn_offset = 1 + len(dcid)
    sample = (pn_bytes + ciphertext)[4:20]
    mask = keys.mask(sample)
    protected_first = first ^ (mask[0] & 0x1F)
    protected_pn = bytes(b ^ m for b, m in zip(pn_bytes, mask[1:3]))
    assert pn_offset + 2 == len(header)
    return bytes([protected_first]) + dcid + protected_pn + ciphertext


def _stream_frame(stream_id: int, offset: int, data: bytes) -> bytes:
    def v(x):
        return bytes([x]) if x < 64 else bytes([0x40 | (x >> 8), x & 0xFF])
    return bytes([0x0E]) + v(stream_id) + v(offset) + v(len(data)) + data   # STREAM with OFF+LEN


def test_key_phase_flip_switches_to_the_next_secret():
    keys = QuicKeys(b"\x07" * 32, hashlib.sha256, 16, "gcm")
    dcid = b"\xab" * 8
    datagrams = [
        _protect_short(keys, dcid, 0, _stream_frame(0, 0, b"hello "), 0),
        _protect_short(keys.next_phase(), dcid, 1, _stream_frame(0, 6, b"after-update "), 1),
        _protect_short(keys.next_phase().next_phase(), dcid, 2, _stream_frame(0, 19, b"twice"), 0),
    ]
    out = _decrypt_direction(datagrams, None, keys, None, short_dcid_len=len(dcid))
    assert out.packets_failed == 0 and out.key_updates == 2
    assert out.stream(0) == b"hello after-update twice"


def test_walk_frames_skips_every_transport_frame_type():
    frames = (b"\x01" + b"\x02\x05\x00\x00\x01" + b"\x04\x00\x00\x00" + b"\x05\x00\x00"
              + b"\x07\x02ab" + b"\x10\x05" + b"\x11\x00\x05" + b"\x12\x05" + b"\x14\x05" + b"\x15\x00\x05"
              + b"\x16\x05" + b"\x18\x01\x00\x04abcd" + b"\x00" * 16 + b"\x19\x01" + b"\x1a" + b"x" * 8
              + b"\x1e" + _stream_frame(4, 0, b"data") + b"\x06\x00\x02hi")
    out = FrameData()
    assert walk_frames(frames, out)
    assert out.streams == {4: [(0, b"data")]} and out.crypto == [(0, b"hi")]


# ---------------------------------------------------------------------------
# QPACK
# ---------------------------------------------------------------------------

def _huffman(text: str) -> bytes:
    return HuffmanEncoder(REQUEST_CODES, REQUEST_CODES_LENGTH).encode(text.encode())


def test_qpack_static_and_literal_field_lines():
    ua = _huffman("test-agent/1.0")
    block = (b"\x00\x00"                                   # RIC 0, base 0
             + bytes([0xC0 | 17])                          # indexed static: :method GET
             + bytes([0x50 | 0x00]) + bytes([len(b"example.com")]) + b"example.com"   # :authority literal
             + bytes([0x5F, 95 - 15]) + bytes([0x80 | len(ua)]) + ua               # user-agent (idx 95), Huffman
             + bytes([0x20 | 0x03]) + b"x-a" + b"\x01" + b"1")                     # literal name
    assert decode_field_section(block) == [(":method", "GET"), (":authority", "example.com"),
                                           ("user-agent", "test-agent/1.0"), ("x-a", "1")]


def test_qpack_dynamic_table_from_encoder_stream():
    # encoder: set capacity 100, insert literal name "x-custom: v1", insert static-name user-agent: ua1
    encoder = bytes([0x3F, 100 - 31]) + bytes([0x40 | 8]) + b"x-custom" + b"\x02v1" + bytes([0xC0 | 0x3F, 95 - 63]) + b"\x03ua1"
    table = parse_encoder_stream(encoder)
    assert table == [("x-custom", "v1"), ("user-agent", "ua1")]
    # field section: max entries 100 // 32 = 3; RIC=2 -> encoded (2 % (2*3)) + 1 = 3; base = 2 (delta 0)
    block = b"\x03\x00" + bytes([0x80 | 1]) + bytes([0x80 | 0])   # relative 1 -> abs 0, relative 0 -> abs 1
    assert decode_field_section(block, table, max_table_capacity=100) == table
    assert decode_field_section(block, [], max_table_capacity=100) is None   # missing entries: no partial result


def test_static_table_spot_checks():
    assert STATIC_TABLE[0] == (":authority", "") and STATIC_TABLE[17] == (":method", "GET")
    assert STATIC_TABLE[95] == ("user-agent", "") and STATIC_TABLE[98] == ("x-frame-options", "sameorigin")


# ---------------------------------------------------------------------------
# CompressedCertificate (RFC 8879)
# ---------------------------------------------------------------------------

def test_zlib_compressed_certificate_is_decompressed():
    certificate_body = b"\x00" + b"\x00\x00\x07" + b"\x00\x00\x02" + b"AB" + b"\x00\x00"
    compressed = zlib.compress(certificate_body)
    message = (1).to_bytes(2, "big") + len(certificate_body).to_bytes(3, "big") + len(compressed).to_bytes(3, "big") + compressed
    assert _decompress_certificate(message) == certificate_body
    wrong_length = message[:2] + (len(certificate_body) + 1).to_bytes(3, "big") + message[5:]
    assert _decompress_certificate(wrong_length) is None
    unknown_algorithm = (99).to_bytes(2, "big") + message[2:]
    assert _decompress_certificate(unknown_algorithm) is None


def _compressed_certificate_message(algorithm: int, compressed: bytes, plain_length: int) -> bytes:
    return (algorithm.to_bytes(2, "big") + plain_length.to_bytes(3, "big")
            + len(compressed).to_bytes(3, "big") + compressed)


def test_zstd_compressed_certificate_is_decompressed():
    """zstd is standard library only from Python 3.14 (`compression.zstd`)."""
    zstd = pytest.importorskip("compression.zstd")
    certificate_body = b"\x00" + b"certificate-list " * 40
    message = _compressed_certificate_message(3, zstd.compress(certificate_body), len(certificate_body))
    assert _decompress_certificate(message) == certificate_body


def test_zstd_certificate_is_left_unread_without_the_module(monkeypatch):
    """On Python < 3.14 there is no zstd: the certificate stays unread (None,
    so the certificate checks are inapplicable), exactly like brotli when the
    package is missing. It must never raise."""
    import builtins

    real_import = builtins.__import__

    def no_zstd(name, *args, **kwargs):
        if name == "compression" or name.startswith("compression."):
            raise ImportError("No module named 'compression'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_zstd)
    message = _compressed_certificate_message(3, b"\x28\xb5\x2f\xfd anything", 17)
    assert _decompress_certificate(message) is None


def test_brotli_compressed_certificate_is_decompressed():
    brotli = pytest.importorskip("brotli")
    certificate_body = b"\x00" + b"\x00\x00\x07" + b"\x00\x00\x02" + b"AB" + b"\x00\x00"
    compressed = brotli.compress(certificate_body)
    message = (2).to_bytes(2, "big") + len(certificate_body).to_bytes(3, "big") + len(compressed).to_bytes(3, "big") + compressed
    assert _decompress_certificate(message) == certificate_body


def test_real_chrome_brotli_certificate_is_read_on_tcp_and_quic():
    """Chrome offers only brotli and Cloudflare uses it, so this real
    capture's certificate is unreadable without the brotli package."""
    pytest.importorskip("brotli")
    keylog, _embedded, flows = _chrome_quic()
    for bundle in build_flow_fingerprints(flows, keylog):
        assert "cloudflare-quic.com" in bundle.cert_san_dns_names, bundle.protocol
        assert bundle.ja4x == "a373a9f83c6b_2bab15409345_7bf9a7bf7029"
        result = check_certificate_cn_matches_requested_host(bundle)
        assert result.applicable and result.passed


def test_quic_flow_without_keylog_entry_is_not_decrypted():
    _keylog, _embedded, flows = _chrome_quic()
    quic = next(f for f in flows if f.protocol.value == "udp")
    from changeling.fingerprinting.tls_decrypt import parse_keylog
    assert decrypt_quic_flow(quic, parse_keylog("CLIENT_RANDOM " + "00" * 32 + " " + "11" * 48)) is None


def test_garbage_udp_flow_is_ignored():
    pkt = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=5000, dport=443) / Raw(b"\x40" + b"\x00" * 60)
    flow = next(iter(create_flows([pkt]).values()))
    keylog, _e, _f = _chrome_quic()
    assert decrypt_quic_flow(flow, keylog) is None
