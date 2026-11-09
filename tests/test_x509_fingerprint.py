"""
Tests for JA4X certificate fingerprinting.

The OID-to-DER-bytes encoding is checked against a well-known, independently
verifiable fact: OID 2.5.4.3 (commonName) always DER-encodes to the bytes
0x55 0x04 0x03 -- this is a fixed property of ASN.1's encoding rules, not
something specific to this project or to FoxIO's algorithm, so it's safe to
assert directly rather than treat as a self-consistency-only check.

JA4X itself (the overall a_b_c construction) has no available independently
published test vector with a known input certificate to validate against --
same situation as JA4H2/JA4Q -- so those tests check self-consistency and
behavioral properties (determinism, differs when the certificate differs,
correctly returns None when no certificate is present) using certificates
built with the `cryptography` library itself.
"""

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from changeling.fingerprinting.x509_fingerprint import (
    analyze_certificate_validity,
    extract_extension_oids,
    extract_issuer_oids,
    extract_ja4x,
    extract_leaf_certificate_der,
    extract_subject_oids,
    find_certificate_message_bytes,
    oid_to_der_bytes,
    parse_leaf_certificate,
)
from changeling.models.flow import Flow, Protocol


def _make_flow(client_ip: str, client_port: int, server_ip: str, server_port: int) -> Flow:
    """Builds a Flow where src_ip/src_port is the CLIENT -- the Flow model
    defines direction_of() relative to src_ip/src_port as the ORIGINATOR
    (see flow.py), and in a normal TLS connection the client is the one that
    opens it. The server must be dst_ip/dst_port so its packets correctly
    come back as RESPONDER, which is what find_certificate_message_bytes
    filters for."""
    now = datetime.datetime.now()
    return Flow(
        flow_id="test-cert-flow",
        protocol=Protocol.TCP,
        src_ip=client_ip,
        src_port=client_port,
        dst_ip=server_ip,
        dst_port=server_port,
        first_seen=now,
        last_seen=now,
    )


# ---------------------------------------------------------------------------
# OID DER encoding -- checked against a well-known, independently verifiable fact
# ---------------------------------------------------------------------------

def test_oid_to_der_bytes_common_name():
    # 2.5.4.3 (commonName) is a textbook ASN.1 example: 85 = 2*40+5, then
    # single-byte arcs 4 and 3.
    assert oid_to_der_bytes("2.5.4.3") == bytes([0x55, 0x04, 0x03])


def test_oid_to_der_bytes_country_name():
    # 2.5.4.6 (countryName)
    assert oid_to_der_bytes("2.5.4.6") == bytes([0x55, 0x04, 0x06])


def test_oid_to_der_bytes_handles_multi_byte_arc():
    # 1.2.840.113549.1.1.11 (sha256WithRSAEncryption) -- arc 840 needs
    # base-128 multi-byte encoding: 840 = 0x348 = 0b11_0100_1000, split into
    # 7-bit groups (6, 0x48) -> bytes [0x86, 0x48] (continuation bit on first).
    der = oid_to_der_bytes("1.2.840.113549.1.1.11")
    assert der[0] == 1 * 40 + 2  # first two arcs combined
    assert der[1:3] == bytes([0x86, 0x48])  # 840, base-128 encoded


# ---------------------------------------------------------------------------
# building synthetic certificates + a fake plaintext TLS 1.2 Certificate message
# ---------------------------------------------------------------------------

def _build_self_signed_cert(common_name: str, org: str = "Test Org", include_san: bool = True) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
    )
    if include_san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False
        )
    return builder.sign(key, hashes.SHA256())


def _build_certificate_message(cert: x509.Certificate) -> bytes:
    """Wraps a certificate's DER bytes in a plaintext TLS 1.2 Certificate
    handshake message (record header + handshake header + certificate_list)
    -- exactly what extract_leaf_certificate_der expects to unwrap."""
    der = cert.public_bytes(encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER)

    cert_entry = len(der).to_bytes(3, "big") + der
    cert_list = cert_entry  # single certificate, no chain
    handshake_body = len(cert_list).to_bytes(3, "big") + cert_list
    handshake = bytes([0x0B]) + len(handshake_body).to_bytes(3, "big") + handshake_body
    record = bytes([0x16, 0x03, 0x03]) + len(handshake).to_bytes(2, "big") + handshake
    return record


def _flow_with_certificate(cert: x509.Certificate) -> Flow:
    flow = _make_flow(client_ip="10.0.0.5", client_port=51234, server_ip="93.184.216.34", server_port=443)
    message = _build_certificate_message(cert)
    scapy_packet = (
        IP(src="93.184.216.34", dst="10.0.0.5")
        / TCP(sport=443, dport=51234)
        / Raw(load=message)
    )
    flow.packets.append(scapy_packet)
    return flow


# ---------------------------------------------------------------------------
# message parsing
# ---------------------------------------------------------------------------

def test_find_certificate_message_bytes_locates_responder_packet():
    cert = _build_self_signed_cert("example.com")
    flow = _flow_with_certificate(cert)

    raw = find_certificate_message_bytes(flow)

    assert raw is not None
    assert raw[0] == 0x16
    assert raw[5] == 0x0B


def test_find_certificate_message_bytes_returns_none_with_no_certificate():
    flow = _make_flow(client_ip="10.0.0.5", client_port=51234, server_ip="93.184.216.34", server_port=443)
    scapy_packet = IP(src="93.184.216.34", dst="10.0.0.5") / TCP(sport=443, dport=51234) / Raw(load=b"\x16\x03\x03\x00\x04\x02\x00\x00\x00")
    flow.packets.append(scapy_packet)

    assert find_certificate_message_bytes(flow) is None


def test_extract_leaf_certificate_der_recovers_original_cert_bytes():
    from cryptography.hazmat.primitives.serialization import Encoding

    cert = _build_self_signed_cert("example.com")
    message = _build_certificate_message(cert)

    der = extract_leaf_certificate_der(message)

    assert der == cert.public_bytes(Encoding.DER)


def test_parse_leaf_certificate_recovers_subject_common_name():
    cert = _build_self_signed_cert("spoof-target.example")
    flow = _flow_with_certificate(cert)

    parsed = parse_leaf_certificate(flow)

    assert parsed is not None
    cn = parsed.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == "spoof-target.example"


# ---------------------------------------------------------------------------
# OID sequence extraction
# ---------------------------------------------------------------------------

def test_extract_subject_oids_includes_country_org_and_common_name():
    cert = _build_self_signed_cert("example.com", org="ACME Corp")
    oids = extract_subject_oids(cert)

    assert NameOID.COUNTRY_NAME.dotted_string in oids
    assert NameOID.ORGANIZATION_NAME.dotted_string in oids
    assert NameOID.COMMON_NAME.dotted_string in oids


def test_extract_extension_oids_includes_san_when_present():
    cert_with_san = _build_self_signed_cert("example.com", include_san=True)
    cert_without_san = _build_self_signed_cert("example.com", include_san=False)

    oids_with = extract_extension_oids(cert_with_san)
    oids_without = extract_extension_oids(cert_without_san)

    from cryptography.x509.oid import ExtensionOID
    assert ExtensionOID.SUBJECT_ALTERNATIVE_NAME.dotted_string in oids_with
    assert ExtensionOID.SUBJECT_ALTERNATIVE_NAME.dotted_string not in oids_without


# ---------------------------------------------------------------------------
# full JA4X extraction
# ---------------------------------------------------------------------------

def test_extract_ja4x_has_three_underscore_separated_sections():
    cert = _build_self_signed_cert("example.com")
    flow = _flow_with_certificate(cert)

    ja4x = extract_ja4x(flow)

    assert ja4x is not None
    parts = ja4x.split("_")
    assert len(parts) == 3
    for part in parts:
        assert len(part) == 12


def test_extract_ja4x_is_deterministic():
    cert = _build_self_signed_cert("example.com")
    flow_a = _flow_with_certificate(cert)
    flow_b = _flow_with_certificate(cert)

    assert extract_ja4x(flow_a) == extract_ja4x(flow_b)


def test_extract_ja4x_differs_when_extensions_differ():
    flow_with_san = _flow_with_certificate(_build_self_signed_cert("example.com", include_san=True))
    flow_without_san = _flow_with_certificate(_build_self_signed_cert("example.com", include_san=False))

    assert extract_ja4x(flow_with_san) != extract_ja4x(flow_without_san)


def test_extract_ja4x_subject_and_issuer_sections_match_for_self_signed_cert():
    # A self-signed cert has identical issuer and subject Name objects (same
    # RDN structure), so their OID-sequence hashes should match too.
    cert = _build_self_signed_cert("example.com")
    flow = _flow_with_certificate(cert)

    ja4x = extract_ja4x(flow)
    a, b, _c = ja4x.split("_")
    assert a == b


def test_extract_ja4x_returns_none_when_no_certificate_present():
    flow = _make_flow(client_ip="10.0.0.5", client_port=51234, server_ip="93.184.216.34", server_port=443)
    scapy_packet = IP(src="93.184.216.34", dst="10.0.0.5") / TCP(sport=443, dport=51234) / Raw(load=b"not a certificate message")
    flow.packets.append(scapy_packet)

    assert extract_ja4x(flow) is None


# ---------------------------------------------------------------------------
# validity checks
# ---------------------------------------------------------------------------

def test_analyze_certificate_validity_detects_self_signed():
    cert = _build_self_signed_cert("example.com")
    result = analyze_certificate_validity(cert)
    assert result["is_self_signed"] is True
    assert result["is_expired"] is False
    assert result["is_not_yet_valid"] is False
    assert result["subject_common_name"] == "example.com"


def test_analyze_certificate_validity_detects_expired_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired.example")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=400))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )

    result = analyze_certificate_validity(cert)
    assert result["is_expired"] is True
    

def test_expiry_is_judged_at_the_time_the_certificate_was_presented():
    """Regression: expiry used to be measured against today, so a certificate
    valid when captured read as expired once the capture got old."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old.example")])
    utc = datetime.timezone.utc
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2022, 1, 1, tzinfo=utc))
        .not_valid_after(datetime.datetime(2022, 12, 31, tzinfo=utc))
        .sign(key, hashes.SHA256())
    )
    assert analyze_certificate_validity(cert, at=datetime.datetime(2022, 6, 1, tzinfo=utc))["is_expired"] is False
    assert analyze_certificate_validity(cert, at=datetime.datetime(2023, 6, 1, tzinfo=utc))["is_expired"] is True
    assert analyze_certificate_validity(cert, at=datetime.datetime(2022, 6, 1))["is_expired"] is False  # naive = UTC
    assert analyze_certificate_validity(cert)["is_expired"] is True                                       # no time -> now


def test_real_2022_capture_certificate_was_valid_when_presented():
    import pytest
    pytest.importorskip("brotli")
    from changeling.capture.flow_manager import create_flows
    from changeling.capture.traffic_capture import load_pcap
    from changeling.fingerprinting.bundle import build_flow_fingerprints
    from changeling.fingerprinting.tls_decrypt import resolve_keylog
    from tests.test_foxio_vectors import DATA
    path = DATA / "pcap" / "chrome-cloudflare-quic-with-secrets.pcapng"
    keylog, _ = resolve_keylog(path)
    bundles = build_flow_fingerprints(list(create_flows(load_pcap(str(path))).values()), keylog)
    assert bundles and all(b.cert_is_expired is False for b in bundles)


# --- certificate_was_not_freshly_issued --------------------------------------------

def test_fresh_and_not_yet_valid_certificates_fail_old_ones_pass():
    from changeling.detection.consistency import FRESH_CERTIFICATE_SECONDS, check_certificate_was_not_freshly_issued
    from changeling.models.flow_fingerprint import FlowFingerprint

    def result(age):
        return check_certificate_was_not_freshly_issued(FlowFingerprint(
            flow_id="f", protocol="tcp", captured_at=datetime.datetime(2026, 1, 1), cert_age_seconds=age))

    assert not result(None).applicable
    minted_now = result(300)                         # attacker minted it 5 minutes ago
    assert minted_now.applicable and not minted_now.passed and minted_now.severity == "minor"
    assert not result(3600 + 60).passed              # Let's Encrypt's 1 h backdate doesn't hide it
    assert not result(-120).passed and "not valid yet" in result(-120).detail
    assert result(FRESH_CERTIFICATE_SECONDS).passed
    assert result(40 * 86400).passed


def test_bundle_measures_certificate_age_at_capture_time():
    """The age is connection time minus notBefore, so an attacker who sets
    notBefore to 'right now' still shows up as minutes old."""
    from changeling.fingerprinting.bundle import _apply_certificate
    from changeling.models.flow_fingerprint import FlowFingerprint
    utc = datetime.timezone.utc
    connected = datetime.datetime(2026, 3, 1, 12, 0, tzinfo=utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fresh.example")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(connected - datetime.timedelta(minutes=2))
        .not_valid_after(connected + datetime.timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    bundle = FlowFingerprint(flow_id="f", protocol="tcp", captured_at=connected)
    _apply_certificate(bundle, cert)
    assert bundle.cert_age_seconds == 120 and bundle.cert_is_expired is False


# ---- GUI M1: public key description -----------------------------------------

def _self_signed_with(key):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "k.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)))
    algorithm = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(key, algorithm)


def test_describe_public_key_rsa_and_ec():
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from changeling.fingerprinting.x509_fingerprint import describe_public_key

    assert describe_public_key(_self_signed_with(rsa.generate_private_key(65537, 2048))) == "RSA-2048"
    assert describe_public_key(_self_signed_with(ec.generate_private_key(ec.SECP256R1()))) == "EC-secp256r1"
    assert describe_public_key(_self_signed_with(ed25519.Ed25519PrivateKey.generate())) == "Ed25519"


# ---- GUI M4: public API only for the signature-algorithm name ----

def test_describe_signature_algorithm_no_private_attr():
    import inspect
    from unittest import mock

    from cryptography.x509.oid import ObjectIdentifier

    from changeling.fingerprinting import x509_fingerprint as xf

    assert "_name" not in inspect.getsource(xf.describe_signature_algorithm)

    def fake(dotted):
        return mock.Mock(signature_algorithm_oid=ObjectIdentifier(dotted))
    assert xf.describe_signature_algorithm(fake("1.2.840.113549.1.1.11")) == "sha256WithRSAEncryption"
    assert xf.describe_signature_algorithm(fake("1.2.840.10045.4.3.2")) == "ecdsa-with-SHA256"
    assert xf.describe_signature_algorithm(fake("1.3.101.112")) == "ed25519"
    assert xf.describe_signature_algorithm(fake("1.2.3.4.5")) == "1.2.3.4.5"
