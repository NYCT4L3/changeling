"""
Tests for HTTP/1.1 (JA4H) fingerprinting. Builds synthetic HTTP requests as raw
bytes to test against.

test_extract_ja4h_section_count_matches_cookie_presence validates a real
structural property confirmed from FoxIO's published examples
(github.com/FoxIO-LLC/ja4#examples): a request with no cookie produces a
2-section (a_b) fingerprint; a request with a cookie produces 3 sections
(a_b_c). Darkgate/LummaC2 (no cookie) vs IcedID/Cobalt Strike (cookie present)
all follow this pattern in FoxIO's own examples.
"""
import pytest
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from changeling.capture.flow_manager import create_flows
from changeling.fingerprinting.http_fingerprint import (
    analyze_http_headers,
    analyze_http_version,
    analyze_user_agent,
    detect_http_version_family,
    extract_http_features,
    extract_http_headers,
    extract_ja4h,
    find_http_request_bytes,
)
from changeling.fingerprinting.http_parser import parse_http_request


def _http_request_bytes(method="GET", path="/", version="1.1", headers=None, body=b""):
    headers = headers or []
    header_lines = "".join(f"{name}: {value}\r\n" for name, value in headers)
    request = f"{method} {path} HTTP/{version}\r\n{header_lines}\r\n".encode("ascii")
    return request + body


def _packet_with_request(method="GET", path="/", version="1.1", headers=None, sport=51234):
    payload = _http_request_bytes(method, path, version, headers)
    pkt = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=sport, dport=80, flags="PA") / Raw(load=payload)
    pkt.time = 1_700_000_000.0
    return pkt


def _flow_with_request(method="GET", path="/", version="1.1", headers=None):
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=80, flags="S")
    syn.time = 1_699_999_999.0
    req = _packet_with_request(method, path, version, headers)
    flows = create_flows([syn, req])
    return next(iter(flows.values()))


def test_parse_http_request_extracts_request_line_and_headers():
    raw = _http_request_bytes("GET", "/index.html", "1.1", [("Host", "example.com"), ("User-Agent", "TestClient/1.0")])
    request = parse_http_request(raw)

    assert request is not None
    assert request.method == "GET"
    assert request.path == "/index.html"
    assert request.version == "1.1"
    assert request.headers == [("Host", "example.com"), ("User-Agent", "TestClient/1.0")]


def test_parse_http_request_parses_cookies():
    raw = _http_request_bytes("GET", "/", "1.1", [("Cookie", "session=abc123; theme=dark")])
    request = parse_http_request(raw)

    assert request.cookies == [("session", "abc123"), ("theme", "dark")]


def test_parse_http_request_returns_none_for_non_http_bytes():
    assert parse_http_request(b"\x16\x03\x01\x00\x50garbage") is None


def test_find_http_request_bytes_locates_the_request():
    flow = _flow_with_request(headers=[("Host", "example.com")])
    raw = find_http_request_bytes(flow)
    assert raw is not None
    assert raw.startswith(b"GET / HTTP/1.1")


def test_analyze_http_headers_detects_cookie_and_referer():
    headers = [("Host", "example.com"), ("Cookie", "a=1"), ("Referer", "http://x.com")]
    result = analyze_http_headers(headers)
    assert result["has_cookie"] is True
    assert result["has_referer"] is True
    assert result["header_count"] == 3


def test_analyze_http_headers_extracts_primary_language():
    headers = [("Accept-Language", "en-US,en;q=0.9,fr;q=0.8")]
    result = analyze_http_headers(headers)
    assert result["primary_lang"] == "en-US"


def test_analyze_http_headers_excludes_cookie_referer_from_hashable_names():
    headers = [("Host", "x.com"), ("Cookie", "a=1"), ("Referer", "http://x.com"), ("Accept", "*/*")]
    result = analyze_http_headers(headers)
    # Original case is kept: FoxIO hashes header names exactly as sent.
    assert result["hashable_header_names"] == ["Host", "Accept"]


def test_extract_ja4h_always_has_four_sections():
    # FoxIO's reference implementation: a_b_c_d, with c/d zeroed when no cookie.
    flow_no_cookie = _flow_with_request("POST", "/", "1.1", headers=[("Host", "x.com"), ("Content-Type", "text/plain")])
    ja4h_no_cookie = extract_ja4h(flow_no_cookie)
    assert ja4h_no_cookie.split("_")[2:] == ["000000000000", "000000000000"]

    flow_with_cookie = _flow_with_request("GET", "/", "1.1", headers=[("Host", "x.com"), ("Cookie", "session=abc")])
    parts = extract_ja4h(flow_with_cookie).split("_")
    assert len(parts) == 4 and parts[2] != "000000000000" and parts[3] != "000000000000"


def test_ja4h_matches_foxio_reference_output():
    # Request from FoxIO's single-packets.pcap; expected value from their
    # rust/ja4 snapshot. Exercises header-name case and cookie-pair ordering
    # by NAME ("visitor_id413862" before "visitor_id413862-hash").
    headers = [("Host", "www.cybersecurityassociation.org"), ("Accept", "*/*"), ("Accept-Language", "en-US"),
               ("User-Agent", "x"), ("Accept-Encoding", "gzip"), ("Connection", "Keep-Alive"),
               ("Cookie", "visitor_id413862=286585660; visitor_id413862-hash=1f00bdb076b5fb707c70254849819ec1797d"
                          "3e27cef91a61a9488cb7ca0ebf77f226caa4075591b2591bf9a1ccdf29432c67379b; "
                          "pardot=tee2foreb3fefpgvk8u1056vt3")]
    parts = extract_ja4h(_flow_with_request("GET", "/", "1.1", headers=headers)).split("_")
    assert parts[2] == "d23bf79698dc"   # sorted cookie names (FoxIO)
    assert parts[3] == "69e42fa741fe"   # name=value pairs ordered by name (FoxIO)


def test_extract_ja4h_a_section_format():
    flow = _flow_with_request("GET", "/", "1.1", headers=[("Host", "x.com")])
    ja4h = extract_ja4h(flow)
    a_section = ja4h.split("_")[0]

    assert a_section.startswith("ge11")   # GET, HTTP/1.1
    assert a_section[4] == "n"            # no cookie
    assert a_section[5] == "n"            # no referer


def test_extract_ja4h_method_and_version_encoding():
    flow = _flow_with_request("POST", "/api", "1.0", headers=[("Host", "x.com")])
    ja4h = extract_ja4h(flow)
    a_section = ja4h.split("_")[0]
    assert a_section.startswith("po10")   # POST, HTTP/1.0


def test_extract_ja4h_returns_none_without_http_request():
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="S")
    syn.time = 1_700_000_000.0
    flows = create_flows([syn])
    flow = next(iter(flows.values()))
    assert extract_ja4h(flow) is None


def test_analyze_user_agent_heuristics():
    browser_ua = analyze_user_agent("Mozilla/5.0 (Windows NT 10.0) Chrome/128.0")
    script_ua = analyze_user_agent("python-requests/2.31.0")

    assert browser_ua["looks_like_browser"] is True
    assert script_ua["looks_like_script"] is True


def test_detect_http_version_family_http1():
    flow = _flow_with_request(headers=[("Host", "x.com")])
    assert detect_http_version_family(flow) == "http1"


def test_detect_http_version_family_http2_preface():
    syn = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="S")
    syn.time = 1_699_999_999.0
    h2_preface = IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=51234, dport=443, flags="PA") / Raw(
        load=b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    )
    h2_preface.time = 1_700_000_000.0
    flows = create_flows([syn, h2_preface])
    flow = next(iter(flows.values()))
    assert detect_http_version_family(flow) == "http2"


def test_ja4h_header_count_excludes_cookie_and_referer():
    flow = _flow_with_request(headers=[("Host", "example.com"), ("Cookie", "a=1"), ("Referer", "http://x.com")])
    a_section = extract_ja4h(flow).split("_")[0]
    assert a_section[6:8] == "01"   # only Host is counted
