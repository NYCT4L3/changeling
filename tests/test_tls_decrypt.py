"""
TLS key-log decryption, end to end on REAL TLS sessions (OpenSSL client and
server talking in memory, see tests/tls_sessions.py): reassembly -> record
walking -> key schedule -> AEAD -> HTTP/ALPN/certificate recovery -> checks.
"""

import pytest
from hpack import Encoder

from crosslayer.capture.flow_manager import create_flows
from crosslayer.detection.consistency import run_all_checks
from crosslayer.detection.scoring import compute_score, determine_verdict
from crosslayer.fingerprinting.bundle import build_flow_fingerprint
from crosslayer.fingerprinting.tls_decrypt import decrypt_flow, load_keylog, parse_keylog
from tests.tls_sessions import make_tls_session


def _flow(session):
    return next(iter(create_flows(session.packets).values()))


def _checks(bundle):
    return {c.check_name: c for c in run_all_checks(bundle)}


def _h2_request(authority: str, user_agent: str) -> bytes:
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    settings_payload = (0x0003).to_bytes(2, "big") + (100).to_bytes(4, "big") + \
        (0x0004).to_bytes(2, "big") + (65535).to_bytes(4, "big")
    settings = len(settings_payload).to_bytes(3, "big") + bytes([0x04, 0x00]) + (0).to_bytes(4, "big") + settings_payload
    block = Encoder().encode([(":method", "GET"), (":authority", authority), (":scheme", "https"), (":path", "/"),
                              ("user-agent", user_agent), ("accept", "*/*")])
    headers = len(block).to_bytes(3, "big") + bytes([0x01, 0x05]) + (1).to_bytes(4, "big") + block
    return preface + settings + headers


def test_tls13_http1_is_decrypted_and_all_http_layer_checks_apply(tmp_path):
    session = make_tls_session(tmp_path, version="1.3", alpn=("h2", "http/1.1"), server_alpn=("http/1.1",))
    flow = _flow(session)

    plain = build_flow_fingerprint(flow)
    assert not plain.decrypted and plain.http_host_header is None and plain.alpn_selected is None

    bundle = build_flow_fingerprint(flow, load_keylog(session.keylog_path))
    assert bundle.decrypted
    assert bundle.alpn_selected == "http/1.1"            # from the encrypted EncryptedExtensions
    assert bundle.http_version_family == "http1"
    assert bundle.http_host_header == "example.com"
    assert bundle.user_agent == "test-agent/1.0"
    assert bundle.ja4h is not None
    assert bundle.cert_san_dns_names == ["example.com"]  # TLS 1.3 certificate, recovered by decryption
    assert bundle.ja4x is not None

    checks = _checks(bundle)
    for name in ("alpn_matches_observed_http_version", "sni_matches_host_header",
                 "certificate_cn_matches_requested_host", "server_choice_within_client_offer"):
        assert checks[name].applicable and checks[name].passed, name
    score = compute_score(list(checks.values()))
    # The test server mints its self-signed certificate seconds before connecting,
    # so the freshly-issued check fires too (as it should for throwaway certificates).
    assert score.failed_checks == ["certificate_is_trustworthy", "certificate_was_not_freshly_issued"]
    assert determine_verdict(score) == "SUSPICIOUS"


@pytest.mark.parametrize("cipher", [
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
])
def test_tls12_aead_suites_decrypt(tmp_path, cipher):
    session = make_tls_session(tmp_path, version="1.2", cipher=cipher)
    bundle = build_flow_fingerprint(_flow(session), load_keylog(session.keylog_path))
    assert bundle.decrypted
    assert bundle.http_host_header == "example.com"
    assert bundle.alpn_selected == "http/1.1"


def test_tls13_http2_headers_are_hpack_decoded(tmp_path):
    session = make_tls_session(tmp_path, version="1.3", alpn=("h2",),
                               request=_h2_request("example.com", "Mozilla/5.0 Chrome/131.0"))
    bundle = build_flow_fingerprint(_flow(session), load_keylog(session.keylog_path))
    assert bundle.http_version_family == "http2"
    assert bundle.alpn_selected == "h2"
    assert bundle.http_host_header == "example.com"
    assert bundle.user_agent == "Mozilla/5.0 Chrome/131.0"
    assert bundle.ja4h2 is not None and bundle.ja4h2.startswith("h2_02_")
    assert bundle.ja4h is not None and bundle.ja4h.startswith("ge20")
    assert _checks(bundle)["alpn_matches_observed_http_version"].passed


def test_spoofed_host_inside_the_tunnel_is_caught_only_with_the_key_log(tmp_path):
    session = make_tls_session(
        tmp_path, version="1.3",
        request=b"GET / HTTP/1.1\r\nHost: evil.example\r\nUser-Agent: Mozilla/5.0 Chrome/131.0\r\n\r\n")
    flow = _flow(session)
    assert not _checks(build_flow_fingerprint(flow))["sni_matches_host_header"].applicable

    checks = _checks(build_flow_fingerprint(flow, load_keylog(session.keylog_path)))
    assert checks["sni_matches_host_header"].applicable and not checks["sni_matches_host_header"].passed
    assert determine_verdict(compute_score(list(checks.values()))) == "FLAGGED"


def test_wrong_keys_leave_the_flow_undecrypted(tmp_path):
    a = make_tls_session(tmp_path / "a", version="1.3")
    b = make_tls_session(tmp_path / "b", version="1.3")
    bundle = build_flow_fingerprint(_flow(a), load_keylog(b.keylog_path))
    assert not bundle.decrypted and bundle.http_host_header is None


def test_corrupted_secret_fails_authentication_instead_of_producing_garbage(tmp_path):
    session = make_tls_session(tmp_path, version="1.3")
    keylog = load_keylog(session.keylog_path)
    for label in keylog.entries:
        for random in keylog.entries[label]:
            keylog.entries[label][random] = bytes(len(keylog.entries[label][random]))
    result = decrypt_flow(_flow(session), keylog)
    assert result is not None and not result.ok
    assert not build_flow_fingerprint(_flow(session), keylog).decrypted


def test_client_hello_split_across_many_small_segments_is_reassembled(tmp_path):
    session = make_tls_session(tmp_path, version="1.3", mss=64)
    flow = _flow(session)
    bundle = build_flow_fingerprint(flow, load_keylog(session.keylog_path))
    assert bundle.ja4 is not None and bundle.ja4s is not None
    assert bundle.decrypted and bundle.http_host_header == "example.com"


def test_keylog_parser_skips_junk_lines():
    random = "ab" * 32
    keylog = parse_keylog(f"# comment\n\ngarbage line\nCLIENT_RANDOM {random} {'cd' * 48}\nCLIENT_RANDOM zz 00\n")
    assert len(keylog) == 1
    assert keylog.get("CLIENT_RANDOM", bytes.fromhex(random)) == bytes.fromhex("cd" * 48)
