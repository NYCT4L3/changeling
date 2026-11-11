"""The server's WHOLE certificate list is kept (chain validation needs it),
and a damaged list is None, never a partial list."""

import hashlib
import zlib
from pathlib import Path

import pytest

from changeling.capture.flow_manager import create_flows
from changeling.capture.traffic_capture import load_pcap
from changeling.fingerprinting.bundle import build_flow_fingerprint
from changeling.fingerprinting.quic_decrypt import decrypt_quic_flow
from changeling.fingerprinting.tls_decrypt import (
    HS_COMPRESSED_CERTIFICATE,
    decrypt_flow,
    resolve_keylog,
    tls13_certificate_list_from_messages,
    tls13_leaf_certificate_from_messages,
)
from changeling.fingerprinting.tls_records import HS_CERTIFICATE, HandshakeMessage
from changeling.fingerprinting.x509_fingerprint import extract_certificate_list_der, extract_leaf_certificate_der
from changeling.models.flow import Protocol
from tests.chain_fixtures import der, make_hierarchy, tls12_certificate_record, tls13_certificate_body

CHROME_QUIC = Path(__file__).parent / "data" / "foxio_ja4" / "pcap" / "chrome-cloudflare-quic-with-secrets.pcapng"


@pytest.fixture(scope="module")
def ders():
    h = make_hierarchy()
    return [der(h.leaf), der(h.intermediate), der(h.root)]


def _message(msg_type: int, body: bytes) -> HandshakeMessage:
    return HandshakeMessage(msg_type, body, (3, 3))


def test_tls12_list_in_wire_order(ders):
    raw = tls12_certificate_record(ders)
    assert extract_certificate_list_der(raw) == ders
    assert extract_leaf_certificate_der(raw) == ders[0]


def test_tls13_list_skips_entry_extensions(ders):
    body = tls13_certificate_body(ders, extensions=b"\x00\x05\x00\x02\xab\xcd")
    messages = [_message(HS_CERTIFICATE, body)]
    assert tls13_certificate_list_from_messages(messages) == ders
    assert tls13_leaf_certificate_from_messages(messages) == ders[0]


def _compressed(algorithm: int, plain: bytes, compressed: bytes) -> bytes:
    return (algorithm.to_bytes(2, "big") + len(plain).to_bytes(3, "big")
            + len(compressed).to_bytes(3, "big") + compressed)


def test_tls13_compressed_list_zlib(ders):
    plain = tls13_certificate_body(ders)
    messages = [_message(HS_COMPRESSED_CERTIFICATE, _compressed(1, plain, zlib.compress(plain)))]
    assert tls13_certificate_list_from_messages(messages) == ders


def test_tls13_compressed_list_brotli(ders):
    brotli = pytest.importorskip("brotli")
    plain = tls13_certificate_body(ders)
    messages = [_message(HS_COMPRESSED_CERTIFICATE, _compressed(2, plain, brotli.compress(plain)))]
    assert tls13_certificate_list_from_messages(messages) == ders


def test_every_truncation_gives_none_not_a_partial_list(ders):
    """Review focus 3: cut the message at EVERY byte. A partial list would
    read as "the server left out its intermediate" and alert."""
    raw = tls12_certificate_record(ders[:2])
    body = tls13_certificate_body(ders[:2], extensions=b"\x00\x05\x00\x00")
    for cut in range(len(raw)):
        assert extract_certificate_list_der(raw[:cut]) is None, cut
    for cut in range(len(body)):
        assert tls13_certificate_list_from_messages([_message(HS_CERTIFICATE, body[:cut])]) is None, cut


def test_lengths_that_disagree_give_none(ders):
    raw = bytearray(tls12_certificate_record(ders[:2]))
    assert extract_certificate_list_der(bytes(raw) + b"\x00") == ders[:2]      # bytes after the record are not ours
    raw[9:12] = (int.from_bytes(raw[9:12], "big") - 1).to_bytes(3, "big")     # list length one short
    assert extract_certificate_list_der(bytes(raw)) is None
    body = tls13_certificate_body(ders[:2]) + b"\x00"                         # trailing byte in the message
    assert tls13_certificate_list_from_messages([_message(HS_CERTIFICATE, body)]) is None


def test_empty_list_gives_none():
    assert extract_certificate_list_der(tls12_certificate_record([])) is None
    assert tls13_certificate_list_from_messages([_message(HS_CERTIFICATE, tls13_certificate_body([]))]) is None
    assert tls13_certificate_list_from_messages([]) is None


def test_real_capture_chain():
    """Chrome -> Cloudflare (brotli-compressed certificates): TCP and QUIC
    both give the whole list, and its first entry is the leaf the bundle
    already fingerprints."""
    pytest.importorskip("brotli")
    keylog, _embedded = resolve_keylog(CHROME_QUIC)
    flows = list(create_flows(load_pcap(str(CHROME_QUIC))).values())
    assert len(flows) == 2
    for flow in flows:
        decrypted = decrypt_flow(flow, keylog) if flow.protocol == Protocol.TCP else decrypt_quic_flow(flow, keylog)
        chain = decrypted.certificate_chain_der
        assert chain is not None and len(chain) >= 2
        assert chain[0] == decrypted.leaf_certificate_der
        assert hashlib.sha256(chain[0]).hexdigest() == build_flow_fingerprint(flow, keylog).cert_sha256
