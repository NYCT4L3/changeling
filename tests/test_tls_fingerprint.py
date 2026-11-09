"""
Tests for TLS/JA4 fingerprinting. Builds synthetic ClientHello byte sequences by
hand (the inverse of crosslayer/fingerprinting/tls_parser.py's parsing logic) to test
against, since we don't have raw captured ClientHello bytes to work from.

These tests validate our own encode<->decode round-trip and the documented JA4
algorithm properties (GREASE exclusion, sort-independence, SNI/ALPN exclusion
from the c-hash). They do NOT validate byte-for-byte agreement with FoxIO's
reference implementation — see the caveat in tls_fingerprint.py's module
docstring.
"""
import os
import struct

import pytest
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from crosslayer.capture.flow_manager import create_flows
from crosslayer.fingerprinting.tls_fingerprint import (
    analyze_tls_handshake,
    extract_alpn,
    extract_ja4,
    extract_sni,
    extract_tls_version,
    find_client_hello_bytes,
    flag_legacy_ssl_version,
)
from crosslayer.fingerprinting.tls_parser import is_grease

GREASE_CIPHER = 0x0A0A
GREASE_EXTENSION = 0x1A1A


def _build_extension(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def _build_sni_extension(hostname: str) -> bytes:
    name_bytes = hostname.encode("ascii")
    entry = bytes([0]) + struct.pack("!H", len(name_bytes)) + name_bytes
    return struct.pack("!H", len(entry)) + entry


def _build_alpn_extension(protocols: list[str]) -> bytes:
    proto_bytes = b"".join(bytes([len(p)]) + p.encode("ascii") for p in protocols)
    return struct.pack("!H", len(proto_bytes)) + proto_bytes


def _build_u16_list_extension(values: list[int]) -> bytes:
    payload = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!H", len(payload)) + payload


def _build_supported_versions_extension(versions: list[int]) -> bytes:
    payload = b"".join(struct.pack("!H", v) for v in versions)
    return bytes([len(payload)]) + payload


def _build_client_hello_record(
    cipher_suites: list[int],
    extensions: list[tuple],  # list of (ext_type, ext_data) already-built tuples
    legacy_version: tuple = (3, 3),
) -> bytes:
    cipher_bytes = b"".join(struct.pack("!H", c) for c in cipher_suites)
    ext_bytes = b"".join(_build_extension(t, d) for t, d in extensions)

    body = (
        bytes(legacy_version)
        + os.urandom(32)
        + bytes([0])                                   # session_id_len = 0
        + struct.pack("!H", len(cipher_bytes)) + cipher_bytes
        + bytes([1, 0])                                # compression_len=1, methods=[null]
        + struct.pack("!H", len(ext_bytes)) + ext_bytes
    )
    handshake = bytes([0x01]) + len(body).to_bytes(3, "big") + body
    record = bytes([0x16, 0x03, 0x01]) + struct.pack("!H", len(handshake)) + handshake
    return record


def _client_hello_packet(cipher_suites, extensions, legacy_version=(3, 3), sport=51234):
    record = _build_client_hello_record(cipher_suites, extensions, legacy_version)
    pkt = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=sport, dport=443, flags="PA") / Raw(load=record)
    pkt.time = 1_700_000_000.0
    return pkt


def _flow_with_client_hello(cipher_suites, extensions, legacy_version=(3, 3)):
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="S")
    syn.time = 1_699_999_999.0
    hello = _client_hello_packet(cipher_suites, extensions, legacy_version)
    flows = create_flows([syn, hello])
    return next(iter(flows.values()))


def _tls13_extensions(sni="example.com", alpn=None, groups=None, sig_algs=None):
    alpn = alpn or ["h2"]
    groups = groups or [0x001D, 0x0017]  # x25519, secp256r1
    sig_algs = sig_algs or [0x0403, 0x0804, 0x0401]
    return [
        (0x0000, _build_sni_extension(sni)),
        (0x000A, _build_u16_list_extension(groups)),
        (0x000D, _build_u16_list_extension(sig_algs)),
        (0x0010, _build_alpn_extension(alpn)),
        (0x002B, _build_supported_versions_extension([0x0304, 0x0303])),  # TLS 1.3, 1.2
    ]


def test_find_client_hello_bytes_locates_the_handshake_record():
    flow = _flow_with_client_hello([0x1301, 0x1302], _tls13_extensions())
    raw = find_client_hello_bytes(flow)
    assert raw is not None
    assert raw[0] == 0x16
    assert raw[5] == 0x01


def test_analyze_tls_handshake_parses_cipher_suites_and_sni():
    ciphers = [0x1301, 0x1302, 0x1303]
    flow = _flow_with_client_hello(ciphers, _tls13_extensions(sni="example.com"))
    ch = analyze_tls_handshake(flow)

    assert ch is not None
    assert ch.cipher_suites == ciphers
    assert ch.sni == "example.com"


def test_extract_sni_and_alpn_round_trip():
    flow = _flow_with_client_hello([0x1301], _tls13_extensions(sni="test.local", alpn=["h2", "http/1.1"]))
    ch = analyze_tls_handshake(flow)

    assert extract_sni(ch) == "test.local"
    assert extract_alpn(ch) == ["h2", "http/1.1"]


def test_extract_tls_version_prefers_supported_versions_extension():
    # legacy_version says TLS 1.2, but supported_versions says the client can
    # actually do TLS 1.3 — JA4 should report the real (higher) version.
    flow = _flow_with_client_hello([0x1301], _tls13_extensions(), legacy_version=(3, 3))
    ch = analyze_tls_handshake(flow)

    version = extract_tls_version(ch)
    assert version["code"] == "13"


def test_extract_tls_version_falls_back_to_legacy_version_without_extension():
    extensions = [(0x0000, _build_sni_extension("example.com"))]  # no supported_versions ext
    flow = _flow_with_client_hello([0x1301], extensions, legacy_version=(3, 3))
    ch = analyze_tls_handshake(flow)

    version = extract_tls_version(ch)
    assert version["code"] == "12"  # legacy_version 0x0303 = TLS 1.2


def test_flag_legacy_ssl_version_flags_old_versions():
    assert flag_legacy_ssl_version("10") is True
    assert flag_legacy_ssl_version("11") is True
    assert flag_legacy_ssl_version("s3") is True
    assert flag_legacy_ssl_version("12") is False
    assert flag_legacy_ssl_version("13") is False


def test_extract_ja4_a_section_format():
    ciphers = [0x1301, 0x1302, 0x1303]
    flow = _flow_with_client_hello(ciphers, _tls13_extensions(sni="example.com", alpn=["h2"]))
    ja4 = extract_ja4(flow)

    assert ja4 is not None
    a_section = ja4.split("_")[0]
    assert a_section.startswith("t13d")   # TCP, TLS1.3, SNI present
    assert a_section.endswith("h2")       # first ALPN char + last char
    assert len(ja4.split("_")) == 3       # a_b_c format


def test_extract_ja4_excludes_grease_from_counts():
    ciphers_with_grease = [GREASE_CIPHER, 0x1301, 0x1302]
    extensions_with_grease = _tls13_extensions() + [(GREASE_EXTENSION, b"")]
    flow = _flow_with_client_hello(ciphers_with_grease, extensions_with_grease)

    ja4 = extract_ja4(flow)
    a_section = ja4.split("_")[0]
    # 2 real ciphers (GREASE excluded) -> "02"
    cipher_count = a_section[4:6]
    assert cipher_count == "02"


def test_extract_ja4_b_section_is_order_independent():
    ciphers_order_1 = [0x1301, 0x1302, 0x1303]
    ciphers_order_2 = [0x1303, 0x1301, 0x1302]

    flow1 = _flow_with_client_hello(ciphers_order_1, _tls13_extensions())
    flow2 = _flow_with_client_hello(ciphers_order_2, _tls13_extensions())

    ja4_1 = extract_ja4(flow1)
    ja4_2 = extract_ja4(flow2)

    b_section_1 = ja4_1.split("_")[1]
    b_section_2 = ja4_2.split("_")[1]
    assert b_section_1 == b_section_2  # sorted before hashing -> order shouldn't matter


def test_extract_ja4_returns_none_without_client_hello():
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="S")
    syn.time = 1_700_000_000.0
    flows = create_flows([syn])
    flow = next(iter(flows.values()))

    assert extract_ja4(flow) is None


def test_is_grease_detects_all_16_reserved_values():
    for b in (0x0A, 0x1A, 0x2A, 0x3A, 0x4A, 0x5A, 0x6A, 0x7A, 0x8A, 0x9A, 0xAA, 0xBA, 0xCA, 0xDA, 0xEA, 0xFA):
        value = (b << 8) | b
        assert is_grease(value) is True
    assert is_grease(0x1301) is False


# --- JA4S (server-side) ---
# See extract_ja4s()'s docstring for the confidence caveat: the a/b sections
# below are validated against two real published FoxIO examples; the c-hash
# (extension sort/exclusion) is inferred by analogy to JA4, not confirmed.

import struct as _struct

from crosslayer.fingerprinting.tls_fingerprint import analyze_server_hello, extract_ja4s, find_server_hello_bytes


def _build_server_hello_record(cipher_suite: int, extensions: list, legacy_version=(3, 3)) -> bytes:
    ext_bytes = b"".join(_build_extension(t, d) for t, d in extensions)
    body = (
        bytes(legacy_version)
        + os.urandom(32)
        + bytes([0])                              # session_id_echo_len = 0
        + struct.pack("!H", cipher_suite)          # single chosen cipher
        + bytes([0])                               # compression_method = null
        + struct.pack("!H", len(ext_bytes)) + ext_bytes
    )
    handshake = bytes([0x02]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x01]) + struct.pack("!H", len(handshake)) + handshake


def _flow_with_server_hello(cipher_suite, extensions, legacy_version=(3, 3)):
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="S")
    syn.time = 1_699_999_998.0
    syn_ack = IP(src="93.184.216.34", dst="10.0.0.1") / TCP(sport=443, dport=51234, flags="SA")
    syn_ack.time = 1_699_999_999.0

    record = _build_server_hello_record(cipher_suite, extensions, legacy_version)
    hello_pkt = IP(src="93.184.216.34", dst="10.0.0.1") / TCP(sport=443, dport=51234, flags="PA") / Raw(load=record)
    hello_pkt.time = 1_700_000_000.0

    flows = create_flows([syn, syn_ack, hello_pkt])
    return next(iter(flows.values()))


def _build_server_supported_version_extension(version: int) -> bytes:
    """ServerHello's supported_versions extension is just the raw 2-byte chosen
    version — no 1-byte list-length prefix like ClientHello's version of this
    extension. Using the client-style builder here would silently misparse."""
    return _struct.pack("!H", version)


def test_find_server_hello_bytes_locates_the_handshake_record():
    flow = _flow_with_server_hello(0x1301, [(0x002B, _build_server_supported_version_extension(0x0304))])
    raw = find_server_hello_bytes(flow)
    assert raw is not None
    assert raw[5] == 0x02  # server_hello handshake type


def test_extract_ja4s_matches_foxio_sliver_malware_example_a_and_b_sections():
    # FoxIO example: JA4S=t130200_1301_a56c5b993250 (TLS 1.3, 2 extensions, no
    # ALPN, chosen cipher 0x1301). We can't reproduce the exact c-hash without
    # knowing FoxIO's exact extension set, but a/b are fully specified.
    extensions = [
        (0x002B, _build_server_supported_version_extension(0x0304)),
        (0x0033, b"\x00\x1d\x00\x20" + os.urandom(32)),  # key_share (dummy, x25519 group id + fake key)
    ]
    flow = _flow_with_server_hello(0x1301, extensions)

    ja4s = extract_ja4s(flow)
    assert ja4s is not None
    a_section, b_section, _c = ja4s.split("_")
    assert a_section == "t130200"
    assert b_section == "1301"


def test_extract_ja4s_matches_foxio_icedid_example_a_and_b_sections():
    # FoxIO example: JA4S=t120300_c030_5e2616a54c73 (TLS 1.2, 3 extensions,
    # no ALPN, chosen cipher 0xc030).
    extensions = [
        (0x000B, b"\x01\x00"),           # ec_point_formats (dummy)
        (0x0017, b""),                    # extended_master_secret (dummy)
        (0xFF01, b"\x00"),                 # renegotiation_info (dummy)
    ]
    flow = _flow_with_server_hello(0xC030, extensions, legacy_version=(3, 3))

    ja4s = extract_ja4s(flow)
    assert ja4s is not None
    a_section, b_section, _c = ja4s.split("_")
    assert a_section == "t120300"
    assert b_section == "c030"


def test_analyze_server_hello_returns_none_without_server_hello():
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="S")
    syn.time = 1_700_000_000.0
    flows = create_flows([syn])
    flow = next(iter(flows.values()))

    assert analyze_server_hello(flow) is None
    assert extract_ja4s(flow) is None


def test_extract_ja4s_excludes_alpn_from_extension_count_grease():
    extensions = [
        (0x002B, _build_server_supported_version_extension(0x0303)),
        (GREASE_EXTENSION, b""),  # should not count
    ]
    flow = _flow_with_server_hello(0x009C, extensions, legacy_version=(3, 3))

    ja4s = extract_ja4s(flow)
    a_section = ja4s.split("_")[0]
    # version=12 (TLS1.2), ext_count should be 1 (GREASE excluded), no ALPN -> "00"
    assert a_section == "t120100"


def test_ja4_empty_sections_use_zero_hash_and_no_trailing_underscore():
    from crosslayer.fingerprinting.tls_fingerprint import _truncated_sha256, ja4_from_client_hello
    from crosslayer.fingerprinting.tls_parser import ClientHello
    hello = ClientHello()
    hello.legacy_version = (3, 3)
    assert ja4_from_client_hello(hello).endswith("_000000000000_000000000000")
    hello.cipher_suites = [0x1301]
    hello.extensions = [(0x000A, b"")]   # one extension, no signature_algorithms
    assert ja4_from_client_hello(hello).split("_")[2] == _truncated_sha256("000a")
