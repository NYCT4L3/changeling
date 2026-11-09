"""A TLS tunnel behind an HTTP CONNECT (explicit proxy). The CONNECT request is
plaintext HTTP/1.1 that talks to the PROXY; it must not be taken for the
tunnelled traffic. Found on a real capture: Chromium through mitmproxy got
alpn_matches_observed_http_version failures (h2 negotiated inside the tunnel
vs "http1" from the CONNECT) and drift baselined on the CONNECT's JA4H."""

from pathlib import Path

from changeling.capture.flow_manager import create_flows
from changeling.capture.traffic_capture import load_pcap
from changeling.detection.consistency import check_alpn_matches_observed_http_version
from changeling.fingerprinting.bundle import build_flow_fingerprints

PCAP = Path("tests/data/foxio_ja4/pcap/https-connect.pcap")


def _tunnel_bundle():
    bundles = build_flow_fingerprints(create_flows(load_pcap(str(PCAP))).values())
    return next(b for b in bundles if b.ja4 is not None)


def test_connect_request_keeps_foxio_ja4h_but_not_the_http_layer():
    bundle = _tunnel_bundle()
    assert bundle.ja4h.startswith("co10")          # FoxIO's reference value is kept
    assert bundle.http_version_family == "unknown"  # the tunnel's protocol isn't visible
    assert bundle.http_host_header is None and bundle.user_agent is None


def test_alpn_check_is_not_fed_the_connect_request():
    bundle = _tunnel_bundle()
    bundle.alpn_selected = "h2"   # what a decrypted handshake with no decrypted request looks like
    bundle.decrypted = True
    result = check_alpn_matches_observed_http_version(bundle)
    assert not (result.applicable and not result.passed)
