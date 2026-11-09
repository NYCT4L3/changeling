"""
End-to-end tests for analyze_flow(): builds full synthetic flows (real TCP/
TLS/HTTP bytes, same style as test_bundle.py) and checks that the whole
pipeline -- capture -> bundle -> checks -> score -> verdict -- lands on the
right verdict for a handful of realistic scenarios.

Also includes the architecture-boundary test: a direct, automated check that
the core detection path (consistency.py, scoring.py, spoofing_detector.py)
never imports from changeling.reference. This is the test that makes "this project
doesn't use a database" a checked fact about the codebase, not just a claim
in a report -- worth running right before a demo.
"""

import ast
import datetime
import struct
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from changeling.detection.spoofing_detector import analyze_flow
from changeling.models.flow import Flow, Protocol

CLIENT_IP, CLIENT_PORT = "10.0.0.5", 51234
SERVER_IP, SERVER_PORT = "93.184.216.34", 443


def _make_flow() -> Flow:
    now = datetime.datetime.now()
    return Flow(
        flow_id="test-detector-flow",
        protocol=Protocol.TCP,
        src_ip=CLIENT_IP,
        src_port=CLIENT_PORT,
        dst_ip=SERVER_IP,
        dst_port=SERVER_PORT,
        first_seen=now,
        last_seen=now,
    )


def _syn_packet():
    return (
        IP(src=CLIENT_IP, dst=SERVER_IP, ttl=128)  # Windows layout below -> Windows TTL
        / TCP(
            sport=CLIENT_PORT, dport=SERVER_PORT, flags="S", window=64240,
            options=[("MSS", 1460), ("NOP", None), ("WScale", 8), ("NOP", None), ("NOP", None), ("SAckOK", b"")],
        )
    )


def _syn_ack_packet():
    return IP(src=SERVER_IP, dst=CLIENT_IP) / TCP(sport=SERVER_PORT, dport=CLIENT_PORT, flags="SA", window=65535)


def _client_data_packet(payload: bytes):
    return IP(src=CLIENT_IP, dst=SERVER_IP, ttl=128) / TCP(sport=CLIENT_PORT, dport=SERVER_PORT, flags="PA") / Raw(load=payload)


def _server_data_packet(payload: bytes):
    return IP(src=SERVER_IP, dst=CLIENT_IP) / TCP(sport=SERVER_PORT, dport=CLIENT_PORT, flags="PA") / Raw(load=payload)


def _tls_record(handshake_type: int, body: bytes) -> bytes:
    handshake = bytes([handshake_type]) + len(body).to_bytes(3, "big") + body
    return bytes([0x16, 0x03, 0x03]) + len(handshake).to_bytes(2, "big") + handshake


def _supported_versions_ext(version: int) -> bytes:
    versions = struct.pack("!H", version)
    return struct.pack("!HH", 0x002B, 1 + len(versions)) + bytes([len(versions)]) + versions


def _server_supported_versions_ext(version: int) -> bytes:
    # ServerHello form: the single chosen version, no list-length prefix.
    return struct.pack("!HHH", 0x002B, 2, version)


def _tls13_required_exts() -> bytes:
    # What a real TLS 1.3 client also sends: supported_groups (x25519),
    # signature_algorithms (ecdsa_secp256r1_sha256), key_share (x25519, 32 bytes).
    groups = struct.pack("!HHHH", 0x000A, 4, 2, 0x001D)
    sigalgs = struct.pack("!HHHH", 0x000D, 4, 2, 0x0403)
    share = struct.pack("!HH", 0x001D, 32) + b"\x11" * 32
    key_share = struct.pack("!HHH", 0x0033, 2 + len(share), len(share)) + share
    return groups + sigalgs + key_share


def _sni_ext(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    entry = bytes([0]) + struct.pack("!H", len(sni_bytes)) + sni_bytes
    name_list = struct.pack("!H", len(entry)) + entry
    return struct.pack("!HH", 0x0000, len(name_list)) + name_list


def _alpn_ext(protocols: list[str]) -> bytes:
    proto_list = b"".join(bytes([len(p)]) + p.encode("ascii") for p in protocols)
    return struct.pack("!HH", 0x0010, 2 + len(proto_list)) + struct.pack("!H", len(proto_list)) + proto_list


def _build_client_hello_record(sni: str, alpn: list[str], legacy_version=(3, 3), tls13=True) -> bytes:
    random_bytes = b"\x00" * 32
    cipher_suites = [0x1301, 0x1302] if tls13 else [0xC02F]
    cipher_bytes = b"".join(struct.pack("!H", c) for c in cipher_suites)
    compression = b"\x00"

    extensions = _sni_ext(sni) + _alpn_ext(alpn)
    if tls13:
        extensions += _supported_versions_ext(0x0304) + _tls13_required_exts()

    body = (
        bytes(legacy_version) + random_bytes + bytes([0])
        + struct.pack("!H", len(cipher_bytes)) + cipher_bytes
        + bytes([len(compression)]) + compression
        + struct.pack("!H", len(extensions)) + extensions
    )
    return _tls_record(0x01, body)


def _build_server_hello_record(alpn_selected: str, tls13: bool = True) -> bytes:
    random_bytes = b"\x00" * 32
    cipher_suite = struct.pack("!H", 0x1301 if tls13 else 0xC02F)
    compression = bytes([0])

    extensions = _alpn_ext([alpn_selected])
    if tls13:
        extensions += _server_supported_versions_ext(0x0304)

    body = (
        bytes([3, 3]) + random_bytes + bytes([0])
        + cipher_suite + compression
        + struct.pack("!H", len(extensions)) + extensions
    )
    return _tls_record(0x02, body)


def _build_http1_request(host: str, user_agent: str) -> bytes:
    text = f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\n\r\n"
    return text.encode("ascii")


# ---------------------------------------------------------------------------
# scenario tests
# ---------------------------------------------------------------------------

def test_analyze_flow_consistent_scenario():
    """Everything agrees: ALPN negotiated http/1.1 and HTTP/1.1 is what's
    observed, SNI matches Host, TLS 1.3 (not legacy) with a browser UA."""
    flow = _make_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("example.com", ["http/1.1"], tls13=True)))
    flow.packets.append(_server_data_packet(_build_server_hello_record("http/1.1", tls13=True)))
    flow.packets.append(_client_data_packet(_build_http1_request("example.com", "Mozilla/5.0 Chrome/120.0")))

    result = analyze_flow(flow)

    assert result.verdict == "CONSISTENT"
    assert result.score.score == 0
    assert result.score.failed_count == 0


def test_analyze_flow_flagged_for_alpn_protocol_violation():
    """Server negotiates h2 via ALPN, but the client then sends a plain
    HTTP/1.1 request -- a direct protocol-rule violation, one critical
    failure, enough alone to cross into FLAGGED."""
    flow = _make_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("example.com", ["h2"], tls13=True)))
    flow.packets.append(_server_data_packet(_build_server_hello_record("h2", tls13=True)))
    flow.packets.append(_client_data_packet(_build_http1_request("example.com", "Mozilla/5.0 Chrome/120.0")))

    result = analyze_flow(flow)

    assert result.verdict == "FLAGGED"
    assert "alpn_matches_observed_http_version" in result.score.failed_checks


def test_analyze_flow_flagged_for_sni_host_mismatch():
    flow = _make_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("bank-real.example", ["http/1.1"], tls13=True)))
    flow.packets.append(_server_data_packet(_build_server_hello_record("http/1.1", tls13=True)))
    flow.packets.append(_client_data_packet(_build_http1_request("evil-phish.example", "Mozilla/5.0 Chrome/120.0")))

    result = analyze_flow(flow)

    assert result.verdict == "FLAGGED"
    assert "sni_matches_host_header" in result.score.failed_checks


def test_analyze_flow_suspicious_for_legacy_tls_with_browser_ua_only():
    """Only a moderate-severity contradiction (claims a modern browser,
    negotiated a TLS version no real browser has used in years) -- not
    severe enough alone to FLAG, but not clean either."""
    flow = _make_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(
        _client_data_packet(_build_client_hello_record("example.com", ["http/1.1"], legacy_version=(3, 1), tls13=False))
    )
    flow.packets.append(_server_data_packet(_build_server_hello_record("http/1.1", tls13=False)))
    flow.packets.append(_client_data_packet(_build_http1_request("example.com", "Mozilla/5.0 Chrome/120.0")))

    result = analyze_flow(flow)

    assert result.verdict == "SUSPICIOUS"
    assert "tls_version_consistent_with_claimed_browser" in result.score.failed_checks


def test_analyze_flow_uncertain_for_tcp_only_flow():
    """Only a SYN/SYN-ACK -- no TLS, no HTTP. Too little cross-layer data to
    call this flow consistent OR flag it."""
    flow = _make_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())

    result = analyze_flow(flow)

    assert result.verdict == "UNCERTAIN"


def test_detection_result_summary_is_human_readable():
    flow = _make_flow()
    flow.packets.append(_syn_packet())
    flow.packets.append(_syn_ack_packet())
    flow.packets.append(_client_data_packet(_build_client_hello_record("example.com", ["h2"], tls13=True)))
    flow.packets.append(_server_data_packet(_build_server_hello_record("h2", tls13=True)))
    flow.packets.append(_client_data_packet(_build_http1_request("example.com", "Mozilla/5.0 Chrome/120.0")))

    result = analyze_flow(flow)
    summary = result.summary()

    assert result.flow_id in summary
    assert result.verdict in summary
    assert "alpn_matches_observed_http_version" in summary


# ---------------------------------------------------------------------------
# architecture boundary -- the test that makes "no database" a checked fact
# ---------------------------------------------------------------------------

def _imported_module_names(source: str) -> set[str]:
    """Parses `source` into an AST and returns every module name actually
    imported (via `import x` or `from x import y`) -- this looks only at
    real import statements, not at any mention of a module's name in a
    comment, docstring, or string literal (a naive substring search would
    false-positive on this very file's own explanatory docstrings)."""
    tree = ast.parse(source)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_core_detection_path_never_imports_reference_module():
    """Parses the actual source of the three core-detection files and
    asserts none of them contain a real import statement naming
    changeling.reference (or any submodule of it). This is the literal mechanism
    behind the project's "doesn't use a database to compare" claim -- if
    this test ever fails, that claim has stopped being true, which is
    exactly what you want to know before a demo, not during it."""
    this_dir = Path(__file__).resolve().parent
    project_root = this_dir.parent
    core_files = [
        project_root / "changeling" / "detection" / "consistency.py",
        project_root / "changeling" / "detection" / "scoring.py",
        project_root / "changeling" / "detection" / "spoofing_detector.py",
    ]

    for path in core_files:
        assert path.exists(), f"expected core detection file not found: {path}"
        imported = _imported_module_names(path.read_text())
        offending = {name for name in imported if name == "changeling.reference" or name.startswith("changeling.reference.")}
        assert not offending, f"{path.name} imports from changeling.reference ({offending}) -- breaks the no-database boundary"