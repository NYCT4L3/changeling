"""
Decryption of cipher suites and handshake shapes that Python's ssl module
can't produce, on REAL sessions from the openssl command-line tool (see
tests/openssl_cli_sessions.py): TLS 1.3 AES-CCM / CCM-8, HelloRetryRequest,
KeyUpdate in both directions, and TLS 1.2 AES-CBC (with and without
encrypt-then-MAC, SHA-1/SHA-384 MACs) and AES-CCM.
"""

import pytest

from changeling.capture.flow_manager import create_flows
from changeling.detection.consistency import check_server_choice_within_client_offer
from changeling.fingerprinting.bundle import build_flow_fingerprint
from changeling.fingerprinting.tls_decrypt import EXT_ENCRYPT_THEN_MAC, decrypt_flow, load_keylog, parse_keylog
from changeling.fingerprinting.tls_fingerprint import analyze_server_hello
from changeling.fingerprinting.tls_records import saw_hello_retry_request
from tests.openssl_cli_sessions import make_cli_session, requires_openssl

pytestmark = requires_openssl


def _flow(session):
    return next(iter(create_flows(session.packets).values()))


def _decrypted_bundle(session):
    flow = _flow(session)
    bundle = build_flow_fingerprint(flow, load_keylog(session.keylog_path))
    return flow, bundle


# OpenSSL 3 only allows the 8-byte-tag CCM_8 suites at security level 0.
@pytest.mark.parametrize("suite,suite_id,cipher", [("TLS_AES_128_CCM_SHA256", 0x1304, None),
                                                   ("TLS_AES_128_CCM_8_SHA256", 0x1305, "DEFAULT:@SECLEVEL=0")])
def test_tls13_ccm_suites_decrypt(tmp_path, suite, suite_id, cipher):
    session = make_cli_session(tmp_path, ciphersuites=suite, cipher=cipher)
    flow, bundle = _decrypted_bundle(session)
    assert bundle.server_cipher_suite == suite_id
    assert bundle.decrypted
    assert bundle.http_host_header == "example.com"
    assert bundle.user_agent == "cli-agent/1.0"
    assert bundle.alpn_selected == "http/1.1"          # from EncryptedExtensions
    assert bundle.cert_san_dns_names == ["example.com"]


def test_hello_retry_request_uses_the_real_server_hello(tmp_path):
    # Client offers a key share only for X25519; the server accepts only P-256 -> HRR.
    session = make_cli_session(tmp_path, client_groups="X25519:P-256", server_groups="P-256")
    flow, bundle = _decrypted_bundle(session)
    assert saw_hello_retry_request(flow)

    server_hello = analyze_server_hello(flow)
    assert not server_hello.is_hello_retry_request
    assert 0x002C not in [ext for ext, _ in server_hello.extensions]   # no HRR cookie

    # Regression: the HRR used to be taken as the ServerHello, so decryption
    # and the server-side fields described the retry request.
    assert bundle.decrypted and bundle.http_host_header == "example.com"
    result = check_server_choice_within_client_offer(bundle)
    assert result.applicable and result.passed


def test_key_update_in_both_directions_keeps_decrypting(tmp_path):
    session = make_cli_session(tmp_path, key_update=True)
    decrypted = decrypt_flow(_flow(session), load_keylog(session.keylog_path))
    assert decrypted.client.key_updates >= 1 and decrypted.server.key_updates >= 1
    assert b"after-client-update" in decrypted.client.application_data
    assert b"after-server-update" in decrypted.server.application_data
    assert decrypted.client.records_failed == 0 and decrypted.server.records_failed == 0


@pytest.mark.parametrize("cipher,suite_id,no_etm", [
    ("ECDHE-ECDSA-AES128-SHA", 0xC009, False),     # encrypt-then-MAC (OpenSSL default)
    ("ECDHE-ECDSA-AES128-SHA", 0xC009, True),      # classic MAC-then-encrypt
    ("ECDHE-ECDSA-AES256-SHA384", 0xC024, False),  # SHA-384 PRF and MAC
    ("ECDHE-ECDSA-AES256-SHA384", 0xC024, True),
])
def test_tls12_cbc_suites_decrypt(tmp_path, cipher, suite_id, no_etm):
    session = make_cli_session(tmp_path, version="1.2", cipher=cipher, no_etm=no_etm)
    flow, bundle = _decrypted_bundle(session)
    assert bundle.server_cipher_suite == suite_id
    etm_ext = EXT_ENCRYPT_THEN_MAC in (bundle.server_extension_types or [])
    assert etm_ext is (not no_etm)
    assert bundle.decrypted
    assert bundle.http_host_header == "example.com"

    decrypted = decrypt_flow(flow, load_keylog(session.keylog_path))
    assert decrypted.client.records_failed == 0 and decrypted.server.records_failed == 0


@pytest.mark.parametrize("cipher,suite_id", [("ECDHE-ECDSA-AES128-CCM", 0xC0AC),
                                             ("ECDHE-ECDSA-AES128-CCM8:@SECLEVEL=0", 0xC0AE)])
def test_tls12_ccm_suites_decrypt(tmp_path, cipher, suite_id):
    session = make_cli_session(tmp_path, version="1.2", cipher=cipher)
    flow, bundle = _decrypted_bundle(session)
    assert bundle.server_cipher_suite == suite_id
    assert bundle.decrypted and bundle.http_host_header == "example.com"


def test_tls12_cbc_with_wrong_master_secret_is_rejected_by_the_mac(tmp_path):
    session = make_cli_session(tmp_path, version="1.2", cipher="ECDHE-ECDSA-AES128-SHA", no_etm=True)
    flow = _flow(session)
    real = load_keylog(session.keylog_path)
    random_hex = next(iter(real.entries["CLIENT_RANDOM"])).hex()
    wrong = parse_keylog(f"CLIENT_RANDOM {random_hex} {'11' * 48}\n")
    decrypted = decrypt_flow(flow, wrong)
    assert decrypted is not None and not decrypted.ok
    assert decrypted.client.application_data == b""
