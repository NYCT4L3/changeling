"""
Section 7 — HTTP Analysis (JA4H).
Analyzes client behavior via HTTP headers, method, version, and header ordering.

JA4H format: a_b_c_d (always four sections)
  a = {method(2)}{version(2)}{cookie_flag}{referer_flag}{header_count(2)}{lang(4)}
      e.g. "ge11cn020000" = GET, HTTP/1.1, cookie present, no referer, 2 headers
      (Cookie/Referer not counted), no Accept-Language
  b = truncated SHA256 (12 hex) of header NAMES in ORIGINAL order AND ORIGINAL
      CASE, comma-joined, Cookie and Referer excluded (HTTP/2 pseudo-headers
      such as :method are excluded too)
  c = truncated SHA256 of the cookie NAMES, sorted, comma-joined
  d = truncated SHA256 of "name=value" cookie pairs, ordered by cookie NAME,
      comma-joined
  c and d are "000000000000" when no cookie was sent.

Confirmed byte-for-byte against FoxIO's reference implementation outputs
over its sample pcaps (tests/test_foxio_vectors.py). Two details that were
wrong here before: the b-hash keeps header-name case, and d sorts pairs by
cookie name (so "id=1" sorts before "id-hash=2"), not by the whole string.
"""

import hashlib
from typing import Any, Optional

from scapy.layers.inet import TCP

from changeling.fingerprinting.packet_utils import packet_src_ip, reference_lookup, tcp_payload

from changeling.fingerprinting.http2_parser import (
    CONNECTION_PREFACE,
    FRAME_TYPE_SETTINGS,
    SETTINGS_PARAM_NAME,
    decode_first_request_headers,
    iter_frames,
    parse_settings_frame,
    strip_connection_preface,
)
from changeling.fingerprinting.http_parser import HTTPRequest, _parse_cookie_header, parse_http_request
from changeling.models.flow import Direction, Flow

# Headers excluded from the b-hash because they're already represented via
# the a-section flags (Cookie -> cookie_flag, Referer -> referer_flag).
_EXCLUDED_FROM_HASH = {"cookie", "referer"}


def find_http_request_bytes(flow: Flow) -> Optional[bytes]:
    """Scan the flow's originator-side TCP payloads for an HTTP/1.x request
    line. Same single-segment assumption as the TLS ClientHello/ServerHello
    finders — a request split across TCP segments won't be found here."""
    for packet in flow.packets:
        if TCP not in packet:
            continue
        src_ip = packet_src_ip(packet)
        if src_ip is None:
            continue
        src_port = int(packet[TCP].sport)
        if flow.direction_of(src_ip, src_port) != Direction.ORIGINATOR:
            continue

        payload = tcp_payload(packet)
        if not payload:
            continue
        first_line_end = payload.find(b"\r\n")
        if first_line_end == -1:
            continue
        first_line = payload[:first_line_end]
        if b" HTTP/" not in first_line:
            continue
        return payload
    return None


def extract_http_headers(request: HTTPRequest) -> list[tuple[str, str]]:
    """Header (name, value) pairs in original wire order."""
    return list(request.headers)


def analyze_http_version(request: HTTPRequest) -> str:
    return request.version


def analyze_user_agent(user_agent_string: str) -> dict:
    """Lightweight heuristic parse — not a full UA-parsing library (deliberately;
    JA4H doesn't need a browser/OS guess, just the raw string). Useful for
    human-readable audit log entries and the LLM explanation layer."""
    ua = user_agent_string or ""
    lowered = ua.lower()
    return {
        "raw": ua,
        "looks_like_browser": any(token in lowered for token in ("mozilla", "chrome", "safari", "firefox", "edg/")),
        "looks_like_script": any(token in lowered for token in ("python", "curl", "wget", "go-http-client", "okhttp")),
    }


def analyze_http_headers(headers: list[tuple[str, str]]) -> dict:
    """Header presence, ordering, connection-related headers, cookie/referer
    detection, and primary Accept-Language — the raw ingredients extract_ja4h
    assembles into the fingerprint string."""
    has_cookie = False
    has_referer = False
    primary_lang = ""

    for name, value in headers:
        lname = name.lower()
        if lname == "cookie":
            has_cookie = True
        elif lname == "referer":
            has_referer = True
        elif lname == "accept-language" and not primary_lang:
            primary_lang = value.split(",")[0].split(";")[0].strip()

    hashable_names = [name for name, _ in headers
                      if name.lower() not in _EXCLUDED_FROM_HASH and not name.startswith(":")]

    return {
        "has_cookie": has_cookie,
        "has_referer": has_referer,
        "primary_lang": primary_lang,
        "header_count": len(headers),
        "hashable_header_names": hashable_names,
    }


def features_from_request(request: HTTPRequest) -> dict:
    """Summarize a parsed HTTP/1.x request into the dict extract_ja4h uses."""
    headers = extract_http_headers(request)
    return {
        "method": request.method,
        "path": request.path,
        "version": request.version,
        "headers": headers,
        "cookies": request.cookies,
        **analyze_http_headers(headers),
    }


def extract_http_features(flow: Flow) -> Optional[dict]:
    """Locate, parse, and summarize the flow's HTTP/1.x request in one call."""
    raw = find_http_request_bytes(flow)
    if raw is None:
        return None
    request = parse_http_request(raw)
    if request is None:
        return None
    return features_from_request(request)


def _lang_code(primary_lang: str) -> str:
    """First 4 characters of the primary Accept-Language value, lowercased;
    "0000" when absent."""
    if not primary_lang:
        return "0000"
    cleaned = primary_lang.replace("-", "").lower()
    return (cleaned + "0000")[:4]


def extract_ja4h(flow: Flow) -> Optional[str]:
    """Compute the JA4H fingerprint string for the flow's HTTP/1.x request."""
    features = extract_http_features(flow)
    if features is None:
        return None
    return ja4h_from_features(features)


def ja4h_from_features(features: dict) -> str:
    """Build the JA4H string from a features dict (features_from_request, or
    the HTTP/2 equivalent built by analyze_decrypted_http)."""
    method_code = features["method"][:2].lower()
    version_code = features["version"].replace(".", "")[:2].zfill(2) if features["version"] else "00"
    cookie_flag = "c" if features["has_cookie"] else "n"
    referer_flag = "r" if features["has_referer"] else "n"
    # JA4H's count excludes Cookie and Referer: they are already encoded by
    # the cookie/referer flags, so counting them too would double-weight them.
    header_count = min(len(features["hashable_header_names"]), 99)
    lang_code = _lang_code(features["primary_lang"])

    a = f"{method_code}{version_code}{cookie_flag}{referer_flag}{header_count:02d}{lang_code}"

    b = _hash12(",".join(features["hashable_header_names"]))

    cookies = features["cookies"] or []
    if not features["has_cookie"] or not cookies:
        return f"{a}_{b}_{_EMPTY_HASH}_{_EMPTY_HASH}"

    by_name = sorted(cookies, key=lambda pair: pair[0])
    c = _hash12(",".join(name for name, _ in by_name))
    d = _hash12(",".join(f"{name}={value}" for name, value in by_name))
    return f"{a}_{b}_{c}_{d}"


_EMPTY_HASH = "000000000000"


def _hash12(text: str) -> str:
    if not text:
        return _EMPTY_HASH
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


def lookup_http_identity(ja4h: str, reference_table) -> Optional[dict]:
    """Match a JA4H value against the reference table.
    Deferred to week 4 (reference table). OPTIONAL enrichment path only."""
    return reference_lookup(reference_table, "ja4h", ja4h)


def detect_http_version_family(flow: Flow) -> str:
    """Determine whether this flow is HTTP/1.x, HTTP/2, or HTTP/3 — routes to
    the correct fingerprinting strategy (header-order vs frame-order).
    HTTP/3 means QUIC transport: a UDP flow is "http3" only if it actually
    carries a QUIC v1 Initial packet (plain UDP such as DNS is "unknown").
    HTTP/2 over TCP starts with the fixed connection preface
    "PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n"; otherwise, if find_http_request_bytes
    finds a recognizable HTTP/1.x request line, it's HTTP/1.x."""
    if flow.protocol.value == "udp":
        # Imported here: quic_fingerprint pulls in the TLS modules, and HTTP
        # routing only needs it for UDP flows.
        from changeling.fingerprinting.quic_fingerprint import find_quic_initial_packet

        return "http3" if find_quic_initial_packet(flow) is not None else "unknown"

    for packet in flow.packets:
        if TCP not in packet:
            continue
        src_ip = packet_src_ip(packet)
        if src_ip is None:
            continue
        src_port = int(packet[TCP].sport)
        if flow.direction_of(src_ip, src_port) != Direction.ORIGINATOR:
            continue
        payload = tcp_payload(packet)
        if payload.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
            return "http2"

    if find_http_request_bytes(flow) is not None:
        return "http1"

    return "unknown"


def find_http2_settings_bytes(flow: Flow) -> Optional[bytes]:
    """Scan the flow's originator-side TCP payloads for the client connection
    preface followed by a SETTINGS frame, returning everything from the frame
    header onward (preface stripped). Same single-segment assumption as the
    other find_*_bytes functions in this module."""
    for packet in flow.packets:
        if TCP not in packet:
            continue
        src_ip = packet_src_ip(packet)
        if src_ip is None:
            continue
        src_port = int(packet[TCP].sport)
        if flow.direction_of(src_ip, src_port) != Direction.ORIGINATOR:
            continue

        payload = tcp_payload(packet)
        if payload.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
            return strip_connection_preface(payload)
    return None


def extract_http2_features(flow: Flow) -> Optional[dict]:
    """Locate and parse the flow's HTTP/2 SETTINGS frame into a summary dict."""
    raw = find_http2_settings_bytes(flow)
    if raw is None:
        return None
    frame = parse_settings_frame(raw)
    if frame is None:
        return None
    return analyze_http2_settings_frame(frame)


def analyze_http2_settings_frame(frame: Any) -> dict:
    """Summarize a parsed SettingsFrame: parameter IDs in original order (the
    fingerprint-worthy ordering signal) plus an id->value map for
    human-readable inspection, e.g. in audit logs."""
    return {
        "param_order": [setting_id for setting_id, _ in frame.settings],
        "param_values": {SETTINGS_PARAM_NAME.get(sid, f"0x{sid:04x}"): val for sid, val in frame.settings},
        "param_count": len(frame.settings),
    }


def extract_ja4h2(flow: Flow) -> Optional[str]:
    """Compute an HTTP/2-equivalent fingerprint from SETTINGS frame behavior,
    analogous to JA4H but for HTTP/2 flows.

    Format: h2_{param_count}_{hash} — this is a PROJECT-SPECIFIC fingerprint,
    not a FoxIO-defined one; JA4+ does not currently publish an official
    HTTP/2 variant, so there's no published reference to validate against
    (unlike JA4/JA4T/JA4S/JA4H above). The hash covers {id}:{value} pairs in
    ORIGINAL order — unlike JA4's ciphers/extensions, SETTINGS order itself is
    a meaningful per-implementation signal and is deliberately NOT sorted
    away.
    """
    raw = find_http2_settings_bytes(flow)
    if raw is None:
        return None
    frame = parse_settings_frame(raw)
    if frame is None:
        return None
    return ja4h2_from_settings(frame)


def ja4h2_from_settings(frame: Any) -> str:
    """Build the JA4H2 string from a parsed SettingsFrame."""
    count = min(len(frame.settings), 99)
    pairs = ",".join(f"{sid:04x}:{val:08x}" for sid, val in frame.settings)
    digest = hashlib.sha256(pairs.encode("ascii")).hexdigest()[:12]

    return f"h2_{count:02d}_{digest}"


def analyze_decrypted_http(client_data: bytes) -> Optional[dict]:
    """Read the HTTP layer out of a DECRYPTED client->server TLS stream (see
    tls_decrypt.py). Returns None if it is neither HTTP/1.x nor HTTP/2, else
    {"family", "ja4h", "ja4h2", "host", "user_agent"}.

    HTTP/1.x: the first request, same parser and JA4H as plaintext flows.
    HTTP/2: JA4H2 from the client's SETTINGS frame, plus the FIRST request's
    HPACK-decoded headers -- :authority / user-agent, and a JA4H with
    version "20" over the regular (non-pseudo) header names. FoxIO's JA4H
    describes HTTP/2 the same way; their HTTP/2 vectors need TLS decryption
    (http2-with-cookies.pcapng, not vendored -- 2 MB), so the pseudo-header
    handling is still unconfirmed, while HTTP/1.1 JA4H is validated.
    """
    if not client_data:
        return None
    if client_data.startswith(CONNECTION_PREFACE):
        frames = iter_frames(strip_connection_preface(client_data))
        settings = next((f for f in frames if f.frame_type == FRAME_TYPE_SETTINGS), None)
        ja4h2 = None
        if settings is not None:
            frame = parse_settings_frame(settings.raw)
            ja4h2 = ja4h2_from_settings(frame) if frame is not None else None
        headers = decode_first_request_headers(frames)
        result = {"family": "http2", "ja4h": None, "ja4h2": ja4h2, "host": None, "user_agent": None}
        if headers:
            result.update(_from_pseudo_header_request(headers, "2.0"))
        return result

    request = parse_http_request(client_data)
    if request is None:
        return None
    features = features_from_request(request)
    return {"family": "http1", "ja4h": ja4h_from_features(features), "ja4h2": None,
            "host": _header_value(features["headers"], "host"),
            "user_agent": _header_value(features["headers"], "user-agent")}


def _from_pseudo_header_request(headers: list[tuple[str, str]], version: str) -> dict:
    """JA4H / Host / User-Agent from an HTTP/2 or HTTP/3 header list
    (pseudo-headers first, then regular headers). Several "cookie" fields
    are allowed in h2/h3 (RFC 9113 8.2.3); their crumbs are combined."""
    pseudo = {name: value for name, value in headers if name.startswith(":")}
    regular = [(name, value) for name, value in headers if not name.startswith(":")]
    cookies: list[tuple[str, str]] = []
    for name, value in regular:
        if name.lower() == "cookie":
            cookies.extend(_parse_cookie_header(value))
    features = {"method": pseudo.get(":method", ""), "version": version, "cookies": cookies,
                **analyze_http_headers(regular)}
    return {"ja4h": ja4h_from_features(features),
            "host": pseudo.get(":authority") or _header_value(regular, "host"),
            "user_agent": _header_value(regular, "user-agent")}


def analyze_decrypted_http3(client_streams: dict[int, bytes], server_streams: dict[int, bytes]) -> Optional[dict]:
    """HTTP/3 counterpart of analyze_decrypted_http, over DECRYPTED QUIC
    stream data (quic_decrypt.py): the first request's QPACK-decoded headers
    give JA4H (version "30" -- FoxIO's HTTP version code for HTTP/3),
    :authority and user-agent. None when no request could be decoded."""
    from changeling.fingerprinting.http3_parser import first_request_headers

    headers = first_request_headers(client_streams, server_streams)
    if not headers:
        return None
    return {"family": "http3", "ja4h2": None, **_from_pseudo_header_request(headers, "3.0")}


def _header_value(headers: list[tuple[str, str]], name: str) -> Optional[str]:
    lname = name.lower()
    for header_name, value in headers:
        if header_name.lower() == lname:
            return value
    return None
