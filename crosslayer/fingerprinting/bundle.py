"""
Section 8b -- Cross-layer bundling.

build_flow_fingerprint() takes a single Flow, calls every applicable
extract_*/analyze_* function and assembles their results into one
FlowFingerprint record. build_flow_fingerprints() does that for a whole
capture and adds capture-level context (DNS answers). Nothing here parses
protocol bytes itself -- it's pure composition over the parser modules.

Optional TLS key log: when one is given and has keys for a flow, the
encrypted layers are recovered by tls_decrypt.py (TCP) or quic_decrypt.py
(QUIC: ALPN, certificate, HTTP/3 request) and fill the SAME fields
the plaintext path fills (HTTP version/Host/User-Agent/JA4H, the server's
ALPN choice, the TLS 1.3 certificate), with `decrypted=True` recorded. The
checks never need to know which path a field came from.

Why this matters for the project's core claim: this is the object the
consistency checks run against. It has zero imports from crosslayer/reference/, so
no reference table can be consulted anywhere before scoring.
"""

from typing import Iterable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from crosslayer.fingerprinting.dns_correlation import addresses_for_name, answers_before, collect_dns_answers
from crosslayer.fingerprinting.http_fingerprint import (
    analyze_decrypted_http,
    analyze_decrypted_http3,
    detect_http_version_family,
    extract_http_features,
    extract_ja4h,
    extract_ja4h2,
    find_http_request_bytes,
)
from crosslayer.fingerprinting.packet_utils import packet_src_ip, packet_ttl
from crosslayer.fingerprinting.quic_decrypt import decrypt_quic_flow
from crosslayer.fingerprinting.quic_fingerprint import extract_ja4q, extract_quic_client_hello, extract_quic_server_hello
from crosslayer.fingerprinting.tcp_fingerprint import extract_ja4t
from crosslayer.fingerprinting.tls_decrypt import KeyLog, decrypt_flow
from crosslayer.fingerprinting.tls_fingerprint import (
    analyze_server_hello,
    analyze_tls_handshake,
    extract_alpn,
    extract_ja4,
    extract_ja4s,
    extract_sni,
    extract_tls_version,
    flag_legacy_ssl_version,
    ja4s_from_server_hello,
)
from crosslayer.fingerprinting.tls_parser import ClientHello, ServerHello
from crosslayer.fingerprinting.x509_fingerprint import (
    analyze_certificate_validity,
    describe_public_key,
    describe_signature_algorithm,
    ja4x_from_certificate,
    parse_leaf_certificate,
)
from crosslayer.models.flow import Flow, Protocol
from crosslayer.models.flow_fingerprint import FlowFingerprint


def _find_header(headers: list[tuple[str, str]], name: str) -> Optional[str]:
    lname = name.lower()
    for header_name, value in headers:
        if header_name.lower() == lname:
            return value
    return None


def _originator_ttls(flow: Flow) -> Optional[list[int]]:
    seen: list[int] = []
    for packet in flow.packets:
        src_ip = packet_src_ip(packet)
        ttl = packet_ttl(packet)
        if src_ip is None or ttl is None or src_ip != flow.src_ip:
            continue
        if ttl not in seen:
            seen.append(ttl)
    return seen or None


def _apply_client_hello(bundle: FlowFingerprint, client_hello: ClientHello) -> None:
    version = extract_tls_version(client_hello)
    bundle.tls_version_code = version["code"]
    bundle.is_legacy_tls = flag_legacy_ssl_version(version["code"])
    bundle.sni = extract_sni(client_hello)
    bundle.alpn_offered = extract_alpn(client_hello) or None
    bundle.client_cipher_suites = list(client_hello.cipher_suites)
    bundle.client_extension_types = [ext_type for ext_type, _ in client_hello.extensions]
    bundle.client_supported_versions = list(client_hello.supported_versions) or None
    bundle.client_supported_groups = list(client_hello.supported_groups) or None
    bundle.client_signature_algorithms = list(client_hello.signature_algorithms) or None


def _apply_server_hello(bundle: FlowFingerprint, server_hello: ServerHello) -> None:
    bundle.alpn_selected = server_hello.alpn_protocol
    bundle.server_cipher_suite = server_hello.cipher_suite
    bundle.server_selected_version = (
        server_hello.supported_version
        if server_hello.supported_version is not None
        else (server_hello.legacy_version[0] << 8) | server_hello.legacy_version[1]
    )
    bundle.server_extension_types = [ext_type for ext_type, _ in server_hello.extensions]


def _apply_certificate(bundle: FlowFingerprint, cert: x509.Certificate) -> None:
    bundle.ja4x = ja4x_from_certificate(cert)
    validity = analyze_certificate_validity(cert, at=bundle.captured_at)
    bundle.cert_is_self_signed = validity["is_self_signed"]
    bundle.cert_is_expired = validity["is_expired"]
    # Seconds between the certificate's notBefore and this connection
    # (negative = not valid yet). For check_certificate_was_not_freshly_issued.
    bundle.cert_age_seconds = (validity["checked_at"] - validity["not_valid_before"]).total_seconds()
    bundle.cert_subject_common_name = validity["subject_common_name"]
    bundle.cert_san_dns_names = validity["san_dns_names"] or None
    bundle.cert_issuer = cert.issuer.rfc4514_string()
    bundle.cert_sha256 = cert.fingerprint(hashes.SHA256()).hex()
    bundle.cert_signature_algorithm = describe_signature_algorithm(cert)
    bundle.cert_public_key = describe_public_key(cert)


def _apply_decryption(bundle: FlowFingerprint, flow: Flow, keylog: KeyLog) -> None:
    decrypted = decrypt_flow(flow, keylog)
    if decrypted is None or not decrypted.ok:
        return
    bundle.decrypted = True
    if decrypted.alpn_selected is not None:
        bundle.alpn_selected = decrypted.alpn_selected
    http = analyze_decrypted_http(decrypted.client.application_data)
    if http is not None:
        bundle.http_version_family = http["family"]
        bundle.ja4h = http["ja4h"]
        bundle.ja4h2 = http["ja4h2"]
        bundle.http_host_header = http["host"]
        bundle.user_agent = http["user_agent"]
    if bundle.ja4x is None and decrypted.leaf_certificate_der:
        try:
            _apply_certificate(bundle, x509.load_der_x509_certificate(decrypted.leaf_certificate_der))
        except ValueError:
            pass


def _apply_quic_decryption(bundle: FlowFingerprint, flow: Flow, keylog: KeyLog) -> None:
    """QUIC with a key log: the server's ALPN (EncryptedExtensions in
    Handshake packets), its certificate, and the first HTTP/3 request --
    the same fields the TCP path fills, so the same checks apply."""
    decrypted = decrypt_quic_flow(flow, keylog)
    if decrypted is None or not decrypted.ok:
        return
    bundle.decrypted = True
    if decrypted.alpn_selected is not None:
        bundle.alpn_selected = decrypted.alpn_selected
    client_streams = {sid: decrypted.client.stream(sid) for sid in decrypted.client.stream_ids()}
    server_streams = {sid: decrypted.server.stream(sid) for sid in decrypted.server.stream_ids()}
    http = analyze_decrypted_http3(client_streams, server_streams)
    if http is not None:
        bundle.http_version_family = "http3"
        bundle.ja4h = http["ja4h"]
        bundle.http_host_header = http["host"]
        bundle.user_agent = http["user_agent"]
    if bundle.ja4x is None and decrypted.leaf_certificate_der:
        try:
            _apply_certificate(bundle, x509.load_der_x509_certificate(decrypted.leaf_certificate_der))
        except ValueError:
            pass


def build_flow_fingerprint(flow: Flow, keylog: Optional[KeyLog] = None) -> FlowFingerprint:
    """Assemble one flow's complete cross-layer fingerprint record. Every
    extract step is independent and failure-tolerant -- a flow missing one
    layer (e.g. a TLS 1.3 flow with no visible certificate, or a QUIC flow
    with no TCP layer at all) still produces a usable record with those
    fields left as None, rather than raising or returning nothing."""
    bundle = FlowFingerprint(
        flow_id=flow.flow_id,
        protocol=flow.protocol.value,
        captured_at=flow.first_seen,
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        src_port=flow.src_port,
        dst_port=flow.dst_port,
    )
    bundle.originator_ttls = _originator_ttls(flow)
    bundle.originator_packet_count = flow.originator_packet_count

    if flow.protocol == Protocol.TCP:
        # --- Transport + TLS over TCP
        bundle.ja4t = extract_ja4t(flow)
        client_hello = analyze_tls_handshake(flow)
        if client_hello is not None:
            _apply_client_hello(bundle, client_hello)
        bundle.ja4 = extract_ja4(flow)
        bundle.ja4s = extract_ja4s(flow)
        server_hello = analyze_server_hello(flow)
        if server_hello is not None:
            _apply_server_hello(bundle, server_hello)
    elif flow.protocol == Protocol.UDP:
        # --- QUIC: the ClientHello rides inside the (publicly decryptable)
        # Initial packet; the same client-side fields apply.
        bundle.ja4q = extract_ja4q(flow)
        quic_hello = extract_quic_client_hello(flow) if bundle.ja4q else None
        if quic_hello is not None:
            _apply_client_hello(bundle, quic_hello)
            bundle.is_legacy_tls = False  # QUIC is TLS 1.3 by definition
        # The server's Initial packets are just as publicly decryptable, so
        # its ServerHello (cipher, version, extensions) is visible too -- the
        # server-side checks run on QUIC exactly as on TCP.
        quic_server_hello = extract_quic_server_hello(flow) if quic_hello is not None else None
        if quic_server_hello is not None:
            _apply_server_hello(bundle, quic_server_hello)
            bundle.ja4s = ja4s_from_server_hello(quic_server_hello, transport="q")

    # --- Plaintext HTTP layer
    bundle.http_version_family = detect_http_version_family(flow)
    if bundle.http_version_family == "http1":
        bundle.ja4h = extract_ja4h(flow)
        features = extract_http_features(flow)
        if bundle.ja4 is not None and (find_http_request_bytes(flow) or b"").startswith(b"CONNECT "):
            # An explicit-proxy tunnel: the plaintext CONNECT talks to the
            # PROXY, and the real traffic is the TLS after it. The JA4H stays
            # (FoxIO fingerprints the CONNECT, tests/test_foxio_vectors.py), but
            # its version, Host and User-Agent don't describe the tunnelled
            # session. Decryption fills them in if it can. Otherwise the ALPN
            # check would compare the tunnel's h2 with the CONNECT's "http1".
            bundle.http_version_family = "unknown"
            features = None
        if features is not None:
            bundle.http_host_header = _find_header(features["headers"], "host")
            bundle.user_agent = _find_header(features["headers"], "user-agent")
    elif bundle.http_version_family == "http2":
        bundle.ja4h2 = extract_ja4h2(flow)

    # --- Plaintext certificate (TLS 1.2 and earlier)
    cert = parse_leaf_certificate(flow)
    if cert is not None:
        _apply_certificate(bundle, cert)

    # --- Encrypted layers, only with a key log for this flow
    if keylog is not None and flow.protocol == Protocol.TCP and bundle.ja4 is not None:
        _apply_decryption(bundle, flow, keylog)
    elif keylog is not None and flow.protocol == Protocol.UDP and bundle.ja4q is not None:
        _apply_quic_decryption(bundle, flow, keylog)

    return bundle


def build_flow_fingerprints(flows: Iterable[Flow], keylog: Optional[KeyLog] = None) -> list[FlowFingerprint]:
    """Bundle every flow of a capture, then attach capture-level context:
    the DNS answers each client received for the name in its SNI."""
    flows = list(flows)
    bundles = [build_flow_fingerprint(flow, keylog) for flow in flows]
    dns = collect_dns_answers(flows)
    if dns:
        for bundle in bundles:
            if bundle.sni:
                name = bundle.sni.rstrip(".").lower()
                entries = dns.get((bundle.src_ip, name))
                answers = answers_before(entries, bundle.captured_at) if entries else []
                if answers:
                    bundle.dns_answers_for_sni = answers
                    bundle.dns_addresses_for_name = addresses_for_name(dns, bundle.src_ip, name)
    return bundles

