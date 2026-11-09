"""
Section 4 — TLS / SSL Analysis (JA4).
Focuses on TLS (modern HTTPS); SSL terminology supported for compatibility only.

JA4 format: a_b_c
  a = t{version}{sni_flag}{cipher_count}{ext_count}{alpn_code}
      e.g. "t13d1517h2" = TLS-over-TCP, TLS 1.3, SNI present, 15 ciphers,
      17 extensions, first ALPN "h2"
  b = truncated SHA256 (12 hex chars) of the cipher suites, SORTED, formatted
      as 4-hex-digit values joined by commas, GREASE excluded
  c = truncated SHA256 (12 hex chars) of [SORTED extension types, GREASE and
      SNI(0x0000)/ALPN(0x0010) excluded] + "_" + [signature algorithms, ORIGINAL
      order], same 4-hex-digit/comma formatting

Source: FoxIO's spec (technical_details/JA4.md) and VALIDATED against the
outputs of FoxIO's reference implementation over their sample pcaps
(tests/test_foxio_vectors.py): JA4 matches 200/201 TCP+QUIC handshakes and
JA4S all of them. The one JA4 difference is deliberate -- for a
non-alphanumeric ALPN we follow the written spec (hex first/last chars),
where their rust code prints "99". SSLv3 version coding ("s3") is not
covered by those vectors.
"""

import hashlib
from typing import Optional

from changeling.fingerprinting.packet_utils import reference_lookup

from changeling.fingerprinting.tls_parser import ClientHello, ServerHello, is_grease, parse_client_hello, parse_server_hello
from changeling.fingerprinting.tls_records import HS_CLIENT_HELLO, find_handshake_message, find_server_hello_message
from changeling.models.flow import Direction, Flow

# Raw wire version -> JA4's 2-character version code.
_VERSION_CODE = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",   # SSLv3 — lower confidence, see module docstring
}

LEGACY_VERSION_CODES = {"s3", "s2", "10", "11"}  # anything below TLS 1.2


def find_client_hello_bytes(flow: Flow) -> Optional[bytes]:
    """Locate the flow's ClientHello and return it as one TLS record
    (record header included), the shape tls_parser.parse_client_hello expects.

    Reads the reassembled client->server TCP stream (tls_records.py), so a
    ClientHello split across several segments or TLS records -- common with
    large post-quantum key shares -- is found intact. Falls back to single
    segments when the stream can't be reassembled. Returns None if there is
    no complete ClientHello."""
    message = find_handshake_message(flow, Direction.ORIGINATOR, HS_CLIENT_HELLO)
    return message.as_record() if message is not None else None


def analyze_tls_handshake(flow: Flow) -> Optional[ClientHello]:
    """Locate and parse the flow's ClientHello. Returns None if no ClientHello
    was found (non-TLS flow, or the fragmentation limitation above)."""
    raw = find_client_hello_bytes(flow)
    if raw is None:
        return None
    return parse_client_hello(raw)


def extract_tls_version(client_hello: ClientHello) -> dict:
    """Determine the highest TLS version the client advertised, ignoring GREASE.
    TLS 1.3 clients advertise their real version via the supported_versions
    extension — legacy_version stays fixed at 0x0303 for backward compatibility,
    so supported_versions takes priority when present."""
    candidates = [v for v in client_hello.supported_versions if not is_grease(v)]
    if candidates:
        raw = max(candidates)
    else:
        raw = (client_hello.legacy_version[0] << 8) | client_hello.legacy_version[1]

    code = _VERSION_CODE.get(raw, "00")
    return {"raw": raw, "code": code}


def extract_cipher_suites(client_hello: ClientHello) -> list[int]:
    """Original wire order, GREASE included (callers filter as needed)."""
    return list(client_hello.cipher_suites)


def extract_tls_extensions(client_hello: ClientHello) -> list[int]:
    """Extension type numbers in original wire order."""
    return [ext_type for ext_type, _ in client_hello.extensions]


def extract_supported_groups(client_hello: ClientHello) -> list[int]:
    return list(client_hello.supported_groups)


def extract_signature_algorithms(client_hello: ClientHello) -> list[int]:
    return list(client_hello.signature_algorithms)


def extract_alpn(client_hello: ClientHello) -> list[str]:
    return list(client_hello.alpn_protocols)


def extract_sni(client_hello: ClientHello) -> Optional[str]:
    return client_hello.sni


def _first_alpn_bytes(extensions: list[tuple[int, bytes]]) -> Optional[bytes]:
    """Raw bytes of the first protocol in the ALPN extension (0x0010), as
    sent on the wire -- not the decoded string, which loses non-ASCII bytes."""
    for ext_type, data in extensions:
        if ext_type != 0x0010 or len(data) < 3:
            continue
        length = data[2]
        value = data[3:3 + length]
        return value if value else None
    return None


def _alpn_code(first_alpn: Optional[bytes]) -> str:
    """JA4's 2-character ALPN field: the first and last characters of the
    first ALPN value; "00" with no ALPN. When either of those characters is
    not an ASCII letter/digit, FoxIO uses the first and last characters of
    the value's HEX encoding instead (e.g. 0x99..0x?9 -> "99") -- confirmed
    against FoxIO's tls-non-ascii-alpn.pcapng test output."""
    if not first_alpn:
        return "00"
    first, last = first_alpn[0], first_alpn[-1]
    if chr(first).isascii() and chr(first).isalnum() and chr(last).isascii() and chr(last).isalnum():
        return chr(first) + chr(last)
    hex_value = first_alpn.hex()
    return hex_value[0] + hex_value[-1]


def _sorted_hex_csv(values: list[int]) -> str:
    return ",".join(f"{v:04x}" for v in sorted(values))


def _ordered_hex_csv(values: list[int]) -> str:
    return ",".join(f"{v:04x}" for v in values)


_EMPTY_HASH = "000000000000"  # JA4 convention for a section with nothing to hash


def _truncated_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12]


def ja4_from_client_hello(client_hello: ClientHello, transport: str = "t") -> str:
    """Build a JA4-style a_b_c string from a parsed ClientHello. `transport`
    is "t" for TLS over TCP (JA4) or "q" for QUIC (JA4Q) -- the only
    difference between the two. Empty sections follow the JA4 convention:
    no ciphers -> b is all zeros; no extensions -> c is all zeros; no
    signature algorithms -> c hashes the extension list alone, with no
    trailing underscore."""
    version = extract_tls_version(client_hello)

    ciphers = [c for c in extract_cipher_suites(client_hello) if not is_grease(c)]
    extensions = [e for e in extract_tls_extensions(client_hello) if not is_grease(e)]
    sig_algs = [s for s in extract_signature_algorithms(client_hello) if not is_grease(s)]
    alpn = extract_alpn(client_hello)
    sni_present = extract_sni(client_hello) is not None

    sni_flag = "d" if sni_present else "i"
    cipher_count = min(len(ciphers), 99)
    ext_count = min(len(extensions), 99)
    alpn_code = _alpn_code(_first_alpn_bytes(client_hello.extensions))

    a = f"{transport}{version['code']}{sni_flag}{cipher_count:02d}{ext_count:02d}{alpn_code}"

    b = _truncated_sha256(_sorted_hex_csv(ciphers)) if ciphers else _EMPTY_HASH

    # c-section excludes SNI (0x0000) and ALPN (0x0010) from the extension list —
    # per FoxIO maintainer clarification (github.com/FoxIO-LLC/ja4/issues/40),
    # this keeps the fingerprint stable regardless of which domain/ALPN is used.
    c_extensions = [e for e in extensions if e not in (0x0000, 0x0010)]
    if not c_extensions and not sig_algs:
        c = _EMPTY_HASH
    elif sig_algs:
        c = _truncated_sha256(_sorted_hex_csv(c_extensions) + "_" + _ordered_hex_csv(sig_algs))
    else:
        c = _truncated_sha256(_sorted_hex_csv(c_extensions))

    return f"{a}_{b}_{c}"


def extract_ja4(flow: Flow) -> Optional[str]:
    """Compute the JA4 core fingerprint string for the flow's ClientHello.
    Returns None if no ClientHello could be located/parsed."""
    client_hello = analyze_tls_handshake(flow)
    if client_hello is None:
        return None
    return ja4_from_client_hello(client_hello, transport="t")


def flag_legacy_ssl_version(version_code: str) -> bool:
    """No legitimate modern browser negotiates SSLv2/SSLv3 (POODLE etc.) or
    TLS 1.0/1.1. Returns True if `version_code` (as produced by
    extract_tls_version()['code']) is one of these — an immediate high-risk
    signal, independent of cross-layer scoring.

    Note: SSLv2 uses a completely different wire format from SSLv3+/TLS and is
    not parsed by tls_parser.py at all — a genuine SSLv2 ClientHello won't reach
    this function via the normal extract_ja4() path. If SSLv2 detection matters
    for your test corpus, it needs a separate parser branch (documented gap)."""
    return version_code in LEGACY_VERSION_CODES


def find_server_hello_bytes(flow: Flow) -> Optional[bytes]:
    """Locate the flow's ServerHello in the reassembled server->client stream
    (same approach as find_client_hello_bytes) and return it as one record."""
    message = find_server_hello_message(flow)  # skips a HelloRetryRequest
    return message.as_record() if message is not None else None


def analyze_server_hello(flow: Flow) -> Optional["ServerHello"]:
    """Locate and parse the flow's ServerHello. Returns None if not found
    (non-TLS flow, capture missing the server side, or the single-segment
    limitation noted on find_client_hello_bytes — the same applies here)."""
    raw = find_server_hello_bytes(flow)
    if raw is None:
        return None
    return parse_server_hello(raw)


def extract_ja4s(flow: Flow) -> Optional[str]:
    """JA4S of the flow's TCP ServerHello (see ja4s_from_server_hello)."""
    server_hello = analyze_server_hello(flow)
    if server_hello is None:
        return None
    return ja4s_from_server_hello(server_hello, transport="t")


def ja4s_from_server_hello(server_hello: "ServerHello", transport: str = "t") -> str:
    """Compute the JA4S (server-side TLS) fingerprint from a ServerHello.
    `transport` is "t" for TCP or "q" for QUIC, as in JA4.

    Format, confirmed against FoxIO's reference implementation outputs (the
    rust/ja4 snapshot tests over FoxIO's sample pcaps, see
    tests/test_foxio_vectors.py): a = transport + version(2) +
    extension_count(2) + alpn(2) -- no SNI flag, the server doesn't echo
    SNI. b = the single CHOSEN cipher suite as 4 hex chars (not hashed).
    c = truncated SHA256 (12 hex) of the extension types in WIRE ORDER (not
    sorted -- unlike JA4's c-section), comma-joined 4-hex values, ALPN
    included.
    """
    raw_version = (
        server_hello.supported_version
        if server_hello.supported_version is not None
        else (server_hello.legacy_version[0] << 8) | server_hello.legacy_version[1]
    )
    version_code = _VERSION_CODE.get(raw_version, "00")

    extensions = [e for e, _ in server_hello.extensions if not is_grease(e)]
    ext_count = min(len(extensions), 99)
    alpn_code = _alpn_code(_first_alpn_bytes(server_hello.extensions))

    a = f"{transport}{version_code}{ext_count:02d}{alpn_code}"
    b = f"{server_hello.cipher_suite:04x}"

    c = _truncated_sha256(_ordered_hex_csv(extensions))

    return f"{a}_{b}_{c}"


def lookup_server_identity(ja4s: str, reference_table) -> Optional[dict]:
    """Match a JA4S value against known-good server fingerprints.
    OPTIONAL enrichment path only — see architecture boundary note above."""
    return reference_lookup(reference_table, "ja4s", ja4s)


def lookup_tls_identity(ja4: str, reference_table) -> Optional[dict]:
    """Match a JA4 value against the reference table.

    Deferred: depends on changeling/reference/reference_db.py (week 4). Belongs to the
    OPTIONAL enrichment path (changeling/detection/reference_enrichment.py) per the
    architecture boundary — never called from the core detection path."""
    return reference_lookup(reference_table, "ja4", ja4)