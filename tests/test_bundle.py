"""
Integration tests for build_flow_fingerprint(): builds full synthetic flows
(TCP handshake + TLS ClientHello/ServerHello + HTTP request, or a QUIC-only
flow) and checks that every applicable layer lands in the right field of the
resulting FlowFingerprint -- the thing these tests are really protecting is
that the bundler correctly WIRES each extract_* function to the right
condition (TCP vs UDP, HTTP/1 vs HTTP/2 vs HTTP/3, TLS 1.2 vs 1.3's visible-
certificate difference), since each extract_* function itself is already
covered by its own module's test suite.
"""

import datetime
import struct

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from changeling.fingerprinting.bundle import build_flow_fingerprint
from changeling.fingerprinting.quic_crypto import derive_initial_secrets, derive_packet_protection_keys
from changeling.models.flow import Flow, Protocol

CLIENT_IP, CLIENT_PORT = "10.0.0.5", 51234
SERVER_IP, SERVER_PORT = "93.184.216.34", 443


def _make_tcp_flow() -> Flow:
    now = datetime.datetime.now()
    return Flow(
        flow_id="test-bundle-flow",
        protocol=Protocol.TCP,
        src_ip=CLIENT_IP,
        src_port=CLIENT_PORT,
        dst_ip=SERVER_IP,
        dst_port=SERVER_PORT,
        first_seen=now,
        last_seen=now,
    )


def _make_udp_flow() -> Flow:
    now = datetime.datetime.now()
    return Flow(
        flow_id="test-bundle-quic-flow",
        protocol=Protocol.UDP,
        src_ip=CLIENT_IP,
        src_port=CLIENT_PORT,
        dst_ip=SERVER_IP,
        dst_port=SERVER_PORT,
        first_seen=now,
        last_seen=now,
    )


def _syn_packet() -> object:
    return (
        IP(src=CLIENT_IP, dst=SERVER_IP)
        / TCP(
            sport=CLIENT_PORT, dport=SERVER_PORT, flags="S", window=64240,
            options=[("MSS", 1460), ("NOP", None), ("WScale", 8), ("NOP", None), ("NOP", None), ("SAckOK", b"")],
        )
    )


def _syn_ack_packet() -> object:
    return IP(src=SERVER_IP, dst=CLIENT_IP) / TCP(sport=SERVER_PORT, dport=CLIENT_PORT, flags="SA", window=65535)


def _client_data_packet(payload: bytes) -> object:
    return IP(src=CLIENT_IP, dst=SERVER_IP) / TCP(sport=CLIENT_PORT, dport=SERVER_PORT, flags="PA") / Raw(load=payload)


def _server_data_packet(payload: bytes) -> object:
    return IP(src=SERVER_IP, dst=CLIENT_IP) / TCP(sport=SERVER_PORT, dport=CLIENT_PORT, flags="PA") / Raw(load=payload)


# ---------------------------------------------------------------------------
# minimal ClientHello / ServerHello record builders
# ---------------------------------------------------------------------------

def _tls_record(handshake_type: int, body: bytes) -> bytes:
    handshake = bytes([handshake_type]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x03]) + len(handshake).to_bytes(2, "big") + handshake


def _supported_versions_ext(version: int) -> bytes:
    versions = struct.pack("!H", version)
    return struct.pack("!HH", 0x002B, 1 + len(versions)) + bytes([len(versions)]) + versions


def _sni_ext(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    entry = bytes([0]) + struct.pack("!H", len(sni_bytes)) + sni_bytes
    name_list = struct.pack("!H", len(entry)) + entry
    return struct.pack("!HH", 0x0000, len(name_list)) + name_list


def _build_client_hello_record(sni: str, tls13: bool = True, legacy_version: tuple = (3, 3)) -> bytes:
    legacy_version_bytes = bytes(legacy_version)
    random_bytes = b"\x00" * 32
    session_id = b""
    cipher_suites = [0x1301, 0x1302] if tls13 else [0xC02F]
    cipher_bytes = b"".join(struct.pack("!H", c) for c in cipher_suites)
    compression = b"\x00"

    extensions = _sni_ext(sni)
    if tls13:
        extensions += _supported_versions_ext(0x0304)

    body = (
        legacy_version_bytes
        + random_bytes
        + bytes([len(session_id)]) + session_id
        + struct.pack("!H", len(cipher_bytes)) + cipher_bytes
        + bytes([len(compression)]) + compression
        + struct.pack("!H", len(extensions)) + extensions
    )
    return _tls_record(0x01, body)


def _build_server_hello_record(tls13: bool = True) -> bytes:
    legacy_version_bytes = bytes([3, 3])
    random_bytes = b"\x00" * 32
    session_id = b""
    cipher_suite = struct.pack("!H", 0x1301 if tls13 else 0xC02F)
    compression = bytes([0])

    extensions = _supported_versions_ext(0x0304) if tls13 else b""

    body = (
        legacy_version_bytes
        + random_bytes
        + bytes([len(session_id)]) + session_id
        + cipher_suite
        + compression
        + struct.pack("!H", len(extensions)) + extensions
    )
    return _tls_record(0x02, body)


def _build_http1_request(host: str, user_agent: str) -> bytes:
    text = f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\n\r\n"
    return text.encode("ascii")


def _build_http2_preface_and_settings() -> bytes:
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    settings_payload = struct.pack("!HI", 0x03, 100) + struct.pack("!HI", 0x04, 65535)
    frame_header = len(settings_payload).to_bytes(3, "big") + bytes([0x04, 0x00]) + (0).to_bytes(4, "big")
    return preface + frame_header + settings_payload


def _build_self_signed_cert(common_name: str) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )


def _build_certificate_message(cert: x509.Certificate) -> bytes:
    der = cert.public_bytes(Encoding.DER)
    cert_entry = len(der).to_bytes(3, "big") + der
    handshake_body = len(cert_entry).to_bytes(3, "big") + cert_entry
    handshake = bytes([0x0B]) + len(handshake_body).to_bytes(3, "big") + handshake_body
    return bytes([0x16, 0x03, 0x03]) + len(handshake).to_bytes(2, "big") + handshake


# ---------------------------------------------------------------------------
# minimal QUIC Initial packet builder (trimmed down from test_quic_fingerprint.py)
# ---------------------------------------------------------------------------

def _encode_varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return bytes([0x40 | (value >> 8), value & 0xFF])
    raise ValueError("test helper only supports small varints")


def _crypto_frame(data: bytes) -> bytes:
    return bytes([0x06]) + _encode_varint(0) + _encode_varint(len(data)) + data


def _build_quic_client_hello_handshake_bytes(sni: str) -> bytes:
    body = (
        b"\x03\x03" + b"\x00" * 32 + b"\x00"
        + struct.pack("!H", 2) + struct.pack("!H", 0x1301)
        + b"\x00"
        + struct.pack("!H", len(_sni_ext(sni))) + _sni_ext(sni)
    )
    return bytes([0x01]) + len(body).to_bytes(3, "big") + body


def _build_quic_initial_packet(dcid: bytes, crypto_data: bytes) -> bytes:
    client_secret, _ = derive_initial_secrets(dcid)
    key, iv, hp = derive_packet_protection_keys(client_secret)

    plaintext_payload = _crypto_frame(crypto_data)
    packet_number = 2
    pn_length = 1
    pn_bytes = packet_number.to_bytes(pn_length, "big")
    unprotected_first_byte = 0xC0 | (pn_length - 1)
    length_value = pn_length + len(plaintext_payload) + 16

    header = (
        bytes([unprotected_first_byte]) + struct.pack("!I", 1)
        + bytes([len(dcid)]) + dcid + bytes([0]) + bytes([0])
        + bytes([0x40 | (length_value >> 8), length_value & 0xFF])
    )
    header_with_real_pn = header + pn_bytes
    nonce = bytes(a ^ b for a, b in zip(iv, (0).to_bytes(len(iv) - pn_length, "big") + pn_bytes))
    ciphertext = AESGCM(key).encrypt(nonce, plaintext_payload, header_with_real_pn)

    sample_offset = 4 - pn_length
    sample = ciphertext[sample_offset:sample_offset + 16]
    encryptor = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()
    protected_first_byte = unprotected_first_byte ^ (mask[0] & 0x0F)
    protected_pn = bytes(b ^ m for b, m in zip(pn_bytes, mask[1:1 + pn_length]))

    return bytes([protected_first_byte]) + header[1:] + protected_pn + ciphertext


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------

def test_build_flow_fingerprint_full_tcp_tls13_http1_stack():
    flow = _make_tcp_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("example.com", tls13=True)))
    flow.packets.append(_server_data_packet(_build_server_hello_record(tls13=True)))
    flow.packets.append(_client_data_packet(_build_http1_request("example.com", "TestAgent/1.0")))

    bundle = build_flow_fingerprint(flow)

    assert bundle.protocol == "tcp"
    assert bundle.ja4t is not None and bundle.ja4t.startswith("64240_")
    assert bundle.ja4 is not None and bundle.ja4.startswith("t13d")
    assert bundle.ja4s is not None
    assert bundle.tls_version_code == "13"
    assert bundle.is_legacy_tls is False
    assert bundle.sni == "example.com"
    assert bundle.http_version_family == "http1"
    assert bundle.ja4h is not None
    assert bundle.http_host_header == "example.com"
    assert bundle.user_agent == "TestAgent/1.0"
    # TLS 1.3 encrypts the Certificate message -- correctly invisible here.
    assert bundle.ja4x is None
    assert bundle.cert_is_self_signed is None


def test_build_flow_fingerprint_captures_sni_host_mismatch_for_week5():
    """This is the exact cross-layer signal Week 5's consistency logic will
    use: SNI (what the TLS handshake says the client wants) vs the HTTP
    Host header (what it then actually asks for) -- a classic domain-
    fronting / impersonation tell. This test only confirms the bundler
    captures both independently; judging the mismatch is Week 5's job."""
    flow = _make_tcp_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("bank-real.example", tls13=True)))
    flow.packets.append(_server_data_packet(_build_server_hello_record(tls13=True)))
    flow.packets.append(_client_data_packet(_build_http1_request("evil-phish.example", "TestAgent/1.0")))

    bundle = build_flow_fingerprint(flow)

    assert bundle.sni == "bank-real.example"
    assert bundle.http_host_header == "evil-phish.example"
    assert bundle.sni != bundle.http_host_header


def test_build_flow_fingerprint_http2_populates_ja4h2_not_ja4h():
    flow = _make_tcp_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("example.com", tls13=True)))
    flow.packets.append(_server_data_packet(_build_server_hello_record(tls13=True)))
    flow.packets.append(_client_data_packet(_build_http2_preface_and_settings()))

    bundle = build_flow_fingerprint(flow)

    assert bundle.http_version_family == "http2"
    assert bundle.ja4h2 is not None
    assert bundle.ja4h is None
    # HPACK compression means Host/User-Agent aren't recoverable without a
    # full HPACK decoder -- documented limitation, correctly left empty.
    assert bundle.http_host_header is None


def test_build_flow_fingerprint_quic_only_leaves_tcp_fields_none():
    flow = _make_udp_flow()
    dcid = b"\x11" * 8
    crypto_data = _build_quic_client_hello_handshake_bytes("example.com")
    packet_bytes = _build_quic_initial_packet(dcid, crypto_data)
    scapy_packet = IP(src=CLIENT_IP, dst=SERVER_IP) / UDP(sport=CLIENT_PORT, dport=443) / Raw(load=packet_bytes)
    flow.packets.append(scapy_packet)

    bundle = build_flow_fingerprint(flow)

    assert bundle.protocol == "udp"
    assert bundle.ja4t is None
    assert bundle.ja4 is None
    assert bundle.ja4s is None
    assert bundle.ja4q is not None
    assert bundle.ja4q.startswith("q")
    # A UDP flow carrying a QUIC Initial is labelled "http3" -- no HTTP/3
    # header fingerprint is built in this project, so both HTTP fields
    # correctly stay empty.
    assert bundle.http_version_family == "http3"
    assert bundle.ja4h is None
    assert bundle.ja4h2 is None


def test_build_flow_fingerprint_legacy_tls_flag_set_for_tls10():
    flow = _make_tcp_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(
        _client_data_packet(_build_client_hello_record("example.com", tls13=False, legacy_version=(3, 1)))
    )

    bundle = build_flow_fingerprint(flow)

    assert bundle.tls_version_code == "10"
    assert bundle.is_legacy_tls is True


def test_build_flow_fingerprint_includes_certificate_layer_for_tls12():
    flow = _make_tcp_flow()
    cert = _build_self_signed_cert("legacy-site.example")
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("legacy-site.example", tls13=False)))
    flow.packets.append(_server_data_packet(_build_server_hello_record(tls13=False)))
    flow.packets.append(_server_data_packet(_build_certificate_message(cert)))

    bundle = build_flow_fingerprint(flow)

    assert bundle.tls_version_code == "12"
    assert bundle.ja4x is not None
    assert bundle.cert_is_self_signed is True
    assert bundle.cert_subject_common_name == "legacy-site.example"


def test_to_dict_is_json_serializable():
    import json

    flow = _make_tcp_flow()
    flow.packets.append(_syn_packet())

    bundle = build_flow_fingerprint(flow)
    data = bundle.to_dict()

    serialized = json.dumps(data)  # raises if anything isn't JSON-friendly
    assert isinstance(data["captured_at"], str)
    assert json.loads(serialized)["flow_id"] == "test-bundle-flow"
    

def test_plain_udp_flow_is_not_labelled_http3():
    from changeling.capture.flow_manager import create_flows
    dns = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=53000, dport=53) / Raw(load=b"\x12\x34\x01\x00")
    dns.time = 1.0
    bundle = build_flow_fingerprint(next(iter(create_flows([dns]).values())))
    assert bundle.http_version_family == "unknown"


# ---- GUI M1: ports + certificate signature/key fields ----------------------

def test_bundle_carries_ports():
    bundle = build_flow_fingerprint(_make_tcp_flow())
    assert bundle.src_port == CLIENT_PORT
    assert bundle.dst_port == SERVER_PORT


def test_bundle_to_dict_has_new_fields():
    data = build_flow_fingerprint(_make_tcp_flow()).to_dict()
    for key in ("src_port", "dst_port", "cert_signature_algorithm", "cert_public_key"):
        assert key in data


def test_certificate_signature_fields_in_bundle(tmp_path):
    from changeling.capture.flow_manager import create_flows
    from tests.tls_sessions import make_tls_session

    session = make_tls_session(tmp_path, version="1.2")
    flow = next(iter(create_flows(session.packets).values()))
    bundle = build_flow_fingerprint(flow)
    assert isinstance(bundle.cert_signature_algorithm, str) and bundle.cert_signature_algorithm
    assert bundle.cert_public_key.startswith(("RSA-", "EC-"))


# ---------------------------------------------------------------------------
# certificate chain result on the flow record
# ---------------------------------------------------------------------------

def _tls12_flow_with_chain(ders: list) -> Flow:
    from tests.chain_fixtures import tls12_certificate_record

    flow = _make_tcp_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("site.example", tls13=False)))
    flow.packets.append(_server_data_packet(_build_server_hello_record(tls13=False)))
    flow.packets.append(_server_data_packet(tls12_certificate_record(ders)))
    return flow


def _test_roots(hierarchy):
    from changeling.fingerprinting.cert_chain import RootStore

    return RootStore.from_certificates([hierarchy.root], version="2026.07.22", date=datetime.date(2026, 7, 22))


def test_bundle_records_the_chain_result():
    from tests.chain_fixtures import der, make_hierarchy

    h = make_hierarchy()
    flow = _tls12_flow_with_chain([der(h.leaf), der(h.intermediate)])
    bundle = build_flow_fingerprint(flow, roots=_test_roots(h))
    assert bundle.cert_chain_status == "trusted" and bundle.cert_chain_end is None
    assert bundle.cert_chain_sent == 2
    assert (bundle.root_store_version, bundle.root_store_date) == ("2026.07.22", "2026-07-22")

    alone = build_flow_fingerprint(_tls12_flow_with_chain([der(h.leaf)]), roots=_test_roots(h))
    assert (alone.cert_chain_status, alone.cert_chain_sent) == ("incomplete", 1)
    assert alone.cert_chain_end == h.leaf.issuer.rfc4514_string()


def test_bundle_skips_an_unparseable_sent_certificate():
    from tests.chain_fixtures import der, make_hierarchy

    h = make_hierarchy()
    flow = _tls12_flow_with_chain([der(h.leaf), b"\x30\x03junk", der(h.intermediate)])
    bundle = build_flow_fingerprint(flow, roots=_test_roots(h))
    assert (bundle.cert_chain_status, bundle.cert_chain_sent) == ("trusted", 3)


def test_bundle_without_a_root_store_leaves_the_fields_none():
    from tests.chain_fixtures import der, make_hierarchy

    h = make_hierarchy()
    bundle = build_flow_fingerprint(_tls12_flow_with_chain([der(h.leaf), der(h.intermediate)]), roots=None)
    assert bundle.ja4x is not None                                  # the leaf is still read
    assert (bundle.cert_chain_status, bundle.cert_chain_end, bundle.cert_chain_sent,
            bundle.root_store_version, bundle.root_store_date) == (None, None, None, None, None)


def test_self_signed_leaf_gets_no_chain_result():
    from tests.chain_fixtures import make_hierarchy

    flow = _make_tcp_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("legacy-site.example", tls13=False)))
    flow.packets.append(_server_data_packet(_build_server_hello_record(tls13=False)))
    flow.packets.append(_server_data_packet(_build_certificate_message(_build_self_signed_cert("legacy-site.example"))))
    bundle = build_flow_fingerprint(flow, roots=_test_roots(make_hierarchy()))
    assert bundle.cert_is_self_signed is True
    assert bundle.cert_chain_status is None and bundle.root_store_version is None


def test_default_roots_come_from_the_root_store(monkeypatch):
    from changeling.fingerprinting import bundle as bundle_module
    from tests.chain_fixtures import der, make_hierarchy

    h = make_hierarchy()
    monkeypatch.setattr(bundle_module.root_store, "load", lambda: _test_roots(h))
    flow = _tls12_flow_with_chain([der(h.leaf), der(h.intermediate)])
    assert bundle_module.build_flow_fingerprints([flow])[0].cert_chain_status == "trusted"
    monkeypatch.setattr(bundle_module.root_store, "load", lambda: None)
    assert bundle_module.build_flow_fingerprints([flow])[0].cert_chain_status is None


def test_stored_bundle_round_trips_the_new_fields(tmp_path):
    from changeling.pipeline import run_pipeline
    from changeling.storage.results_db import ResultsDB
    from tests.chain_fixtures import der, make_hierarchy

    h = make_hierarchy()
    bundle = build_flow_fingerprint(_tls12_flow_with_chain([der(h.leaf)]), roots=_test_roots(h))
    with ResultsDB(tmp_path / "r.db") as db:
        out = run_pipeline([bundle], results_db=db, source="unit")
        stored = db.run_flows(out.run_id)[0]["bundle"]
    assert stored["cert_chain_status"] == "incomplete" and stored["cert_chain_sent"] == 1
    assert stored["cert_chain_end"] == h.leaf.issuer.rfc4514_string()
    assert (stored["root_store_version"], stored["root_store_date"]) == ("2026.07.22", "2026-07-22")
