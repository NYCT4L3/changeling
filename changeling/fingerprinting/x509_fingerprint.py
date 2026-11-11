"""
Section 8 -- Certificate Analysis (JA4X).

JA4X fingerprints the server's X.509 certificate: the SEQUENCE of attribute-
type OIDs in its Issuer name, the same for its Subject name, and the SEQUENCE
of extension OIDs it carries -- a structural fingerprint of "what kind of
certificate is this", not its actual content (values aren't hashed, only
which fields are present and in what order -- same philosophy as JA4's
cipher/extension-list hashing).

SCOPE -- READ THIS FIRST: TLS 1.3 sends the Certificate handshake message
ENCRYPTED, using keys derived from the (EC)DHE key exchange -- it is not
visible on the wire to a passive observer at all, by design (this is one of
the real reasons the industry moved to 1.3). This module can only find a
certificate in a TLS 1.2-or-earlier handshake, where Certificate is still
sent in plaintext, OR in a capture that has already been decrypted some other
way (e.g. via a TLS key log file fed to Wireshark before export). On a
TLS 1.3 flow, extract_ja4x() will correctly return None -- that's the
expected, documented behavior, not a bug. Decrypting TLS 1.3's Certificate
message would require the session's handshake traffic secrets (full ECDHE
key exchange + HKDF key schedule) -- out of scope for this project, and not
obtainable from passive capture alone regardless.

Unlike tls_parser.py/tcp_fingerprint.py's "never trust a library's protocol
dissector" stance, X.509's DER encoding is canonical (ASN.1 DER has exactly
one valid encoding per value -- no ordering ambiguity a library could lose).
So this module uses Python's `cryptography` library to parse the certificate
itself, and only hand-codes the one thing that library doesn't expose
directly: converting an OID's dotted-decimal form (e.g. "2.5.4.3") back into
its raw DER bytes, which is what gets hashed.

VALIDATED against FoxIO's reference implementation outputs
(tests/test_foxio_vectors.py): every leaf certificate in their sample
pcaps, including tunnelled (CONNECT / SOCKS) TLS, gets FoxIO's JA4X.
"""

import hashlib
from typing import Optional

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from changeling.fingerprinting.packet_utils import reference_lookup

from changeling.fingerprinting.tls_records import HS_CERTIFICATE, find_handshake_message
from changeling.models.flow import Direction, Flow

TLS_HANDSHAKE_CONTENT_TYPE = 0x16
TLS_CERTIFICATE_TYPE = 0x0B


def find_certificate_message_bytes(flow: Flow) -> Optional[bytes]:
    """Locate a plaintext TLS Certificate handshake message in the server's
    reassembled stream and return it as one record. Only exists on TLS
    1.2-or-earlier handshakes -- see the module scope note; TLS 1.3
    certificates are recovered by tls_decrypt.py when a key log is given.

    Uses the reassembled stream (tls_records.py), so a certificate chain
    spread across many TCP segments is found intact. Returns None if no
    complete Certificate message was captured."""
    message = find_handshake_message(flow, Direction.RESPONDER, HS_CERTIFICATE)
    return message.as_record() if message is not None else None


def extract_leaf_certificate_der(raw: bytes) -> Optional[bytes]:
    """Parse a TLS Certificate handshake message and return the DER bytes of
    the FIRST certificate in the list -- the server's own ("leaf") cert,
    which is what JA4X fingerprints (not the rest of the chain).

    Wire shape (TLS 1.2, RFC 5246 Section 7.4.2):
      record header (5 bytes: type, version, length)
      handshake header (4 bytes: type=0x0b, 3-byte length)
      certificate_list: 3-byte total-length, then repeated
        {3-byte cert length, cert DER bytes}
    """
    if len(raw) < 6 or raw[0] != TLS_HANDSHAKE_CONTENT_TYPE:
        return None

    record_len = int.from_bytes(raw[3:5], "big")
    handshake = raw[5:5 + record_len]
    if len(handshake) < 4 or handshake[0] != TLS_CERTIFICATE_TYPE:
        return None

    hs_len = int.from_bytes(handshake[1:4], "big")
    body = handshake[4:4 + hs_len]
    if len(body) < 3:
        return None

    list_len = int.from_bytes(body[0:3], "big")
    cert_list = body[3:3 + list_len]
    if len(cert_list) < 3:
        return None

    first_cert_len = int.from_bytes(cert_list[0:3], "big")
    first_cert_der = cert_list[3:3 + first_cert_len]
    if len(first_cert_der) < first_cert_len:
        return None  # truncated -- see single-segment limitation above
    return first_cert_der


def read_certificate_entries(data: bytes, entry_extensions: bool) -> Optional[list[bytes]]:
    """Walk a certificate_list body: repeated {3-byte length, DER} entries,
    each followed by a 2-byte-length extensions block when `entry_extensions`
    (TLS 1.3, RFC 8446 4.4.2). `data` must be EXACTLY the list.

    All or nothing: any length that runs past the buffer, a zero-length
    certificate, trailing bytes or an empty list gives None -- never the
    certificates read so far. A partial list would later look like a server
    that "forgot" its intermediate and be reported as an incomplete chain,
    i.e. a capture defect would become an alert."""
    entries: list[bytes] = []
    pos = 0
    while pos < len(data):
        if pos + 3 > len(data):
            return None
        length = int.from_bytes(data[pos:pos + 3], "big")
        pos += 3
        if length == 0 or pos + length > len(data):
            return None
        entries.append(data[pos:pos + length])
        pos += length
        if entry_extensions:
            if pos + 2 > len(data):
                return None
            pos += 2 + int.from_bytes(data[pos:pos + 2], "big")
            if pos > len(data):
                return None
    return entries or None


def extract_certificate_list_der(raw: bytes) -> Optional[list[bytes]]:
    """Every certificate of a TLS 1.2 Certificate handshake message (same
    wire shape as extract_leaf_certificate_der), in wire order: the leaf
    first, then whatever the server chose to send (usually its
    intermediates, sometimes the root, not always in order).

    Stricter than the leaf function on purpose: the record, the handshake
    message and the list must all be complete and their lengths must agree,
    otherwise the result is None for the WHOLE list (see
    read_certificate_entries for why a partial list is worse than none). The
    leaf function keeps its own, more tolerant reading, so a flow whose
    chain is cut off after the leaf still gets its JA4X and leaf checks; it
    just gets no chain verdict."""
    if len(raw) < 5 or raw[0] != TLS_HANDSHAKE_CONTENT_TYPE:
        return None
    record_len = int.from_bytes(raw[3:5], "big")
    handshake = raw[5:5 + record_len]
    if len(handshake) != record_len or len(handshake) < 4 or handshake[0] != TLS_CERTIFICATE_TYPE:
        return None
    hs_len = int.from_bytes(handshake[1:4], "big")
    body = handshake[4:4 + hs_len]
    if len(body) != hs_len or len(body) < 3:
        return None
    list_len = int.from_bytes(body[0:3], "big")
    if list_len != len(body) - 3:
        return None
    return read_certificate_entries(body[3:], entry_extensions=False)


def parse_certificate_chain_der(flow: Flow) -> Optional[list[bytes]]:
    """The DER of every certificate in the flow's plaintext (TLS 1.2 and
    earlier) Certificate message, leaf first; None when there is no such
    message or it is not complete."""
    raw = find_certificate_message_bytes(flow)
    return extract_certificate_list_der(raw) if raw is not None else None


def parse_leaf_certificate(flow: Flow) -> Optional[x509.Certificate]:
    """Locate and parse the flow's leaf server certificate. Returns None if
    no plaintext Certificate message was found (most commonly: this is a
    TLS 1.3 flow, where that's the expected outcome -- see module docstring)
    or the DER couldn't be parsed."""
    raw = find_certificate_message_bytes(flow)
    if raw is None:
        return None
    der = extract_leaf_certificate_der(raw)
    if der is None:
        return None
    try:
        return x509.load_der_x509_certificate(der)
    except ValueError:
        return None


def _encode_base128(value: int) -> bytes:
    """RFC X.690 base-128 variable-length encoding of a single OID arc: 7
    value bits per byte, continuation bit (0x80) set on every byte except
    the last."""
    if value == 0:
        return bytes([0])
    chunks = []
    while value > 0:
        chunks.append(value & 0x7F)
        value >>= 7
    chunks.reverse()
    return bytes(b | 0x80 for b in chunks[:-1]) + bytes([chunks[-1]])


def oid_to_der_bytes(dotted: str) -> bytes:
    """Converts an OID's dotted-decimal string (e.g. "2.5.4.3", the Common
    Name attribute) into its raw DER-encoded bytes (X.690 Section 8.19):
    the first two arcs are combined as (arc0*40 + arc1) into a single byte,
    every arc after that is base-128-encoded. This is the one piece of raw
    ASN.1 encoding this module hand-codes -- Python's cryptography library
    exposes an OID's dotted string, but not its original DER bytes."""
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        out.extend(_encode_base128(arc))
    return bytes(out)


_EMPTY_SECTION = "000000000000"  # FoxIO's published sentinel for an empty section


def _hash_oid_sequence(oids: list[str]) -> str:
    """Hex-encodes each OID's DER bytes, comma-joins them in their original
    (already-ordered) sequence, SHA256-hashes the result, and truncates to
    12 hex characters -- same truncated-hash style as every other JA4+
    fingerprint in this codebase. An empty sequence produces the documented
    all-zeros sentinel rather than hashing an empty string."""
    if not oids:
        return _EMPTY_SECTION
    hex_oids = [oid_to_der_bytes(oid).hex() for oid in oids]
    joined = ",".join(hex_oids)
    return hashlib.sha256(joined.encode("ascii")).hexdigest()[:12]


def extract_issuer_oids(cert: x509.Certificate) -> list[str]:
    """Attribute-type OIDs from the certificate's Issuer name, in their
    original wire order (e.g. countryName, organizationName, commonName --
    whichever the issuing CA actually included, in whatever order they put
    them)."""
    return [attr.oid.dotted_string for rdn in cert.issuer.rdns for attr in rdn]


def extract_subject_oids(cert: x509.Certificate) -> list[str]:
    """Attribute-type OIDs from the certificate's Subject name, same
    ordering rule as extract_issuer_oids()."""
    return [attr.oid.dotted_string for rdn in cert.subject.rdns for attr in rdn]


def extract_extension_oids(cert: x509.Certificate) -> list[str]:
    """Extension OIDs in their original wire order."""
    return [ext.oid.dotted_string for ext in cert.extensions]


def extract_ja4x(flow: Flow) -> Optional[str]:
    """Compute the JA4X fingerprint string for the flow's leaf server
    certificate. Format: a_b_c, each section a truncated SHA256 hash (or the
    empty-section sentinel): a = issuer attribute-type OIDs, b = subject
    attribute-type OIDs, c = extension OIDs. Returns None if no plaintext
    certificate could be found (expected on TLS 1.3 -- see module docstring)
    or parsed."""
    cert = parse_leaf_certificate(flow)
    if cert is None:
        return None
    return ja4x_from_certificate(cert)


def ja4x_from_certificate(cert: x509.Certificate) -> str:
    """JA4X for an already-parsed certificate (e.g. one recovered from a
    decrypted TLS 1.3 handshake by tls_decrypt.py)."""
    a = _hash_oid_sequence(extract_issuer_oids(cert))
    b = _hash_oid_sequence(extract_subject_oids(cert))
    c = _hash_oid_sequence(extract_extension_oids(cert))

    return f"{a}_{b}_{c}"


def analyze_certificate_validity(cert: x509.Certificate, at=None) -> dict:
    """Structural, database-free certificate sanity checks -- these compare
    the certificate against ITSELF (its own dates, its own issuer/subject
    fields) and against fixed calendar time, never against any external
    reference table, so they stay on the core (non-enrichment) side of the
    architecture boundary. Useful both as an immediate red flag and as
    human-readable detail for the audit log / explanation layer.

    `at` is the moment the certificate was PRESENTED -- the bundle passes the
    flow's capture time. "Expired" means expired when the client saw it:
    measured against today instead, every certificate in an older capture
    eventually reads as expired (this happened to FoxIO's 2022 Chrome ->
    Cloudflare capture). Without `at` (a bare certificate), now is used."""
    from datetime import datetime, timezone

    now = at if at is not None else datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    not_valid_before = cert.not_valid_before_utc
    not_valid_after = cert.not_valid_after_utc

    return {
        "is_self_signed": cert.issuer == cert.subject,
        "is_expired": now > not_valid_after,
        "is_not_yet_valid": now < not_valid_before,
        "not_valid_before": not_valid_before,
        "not_valid_after": not_valid_after,
        "checked_at": now,
        "subject_common_name": _first_common_name(cert.subject),
        "issuer_common_name": _first_common_name(cert.issuer),
        "san_dns_names": extract_san_dns_names(cert),
    }


def extract_san_dns_names(cert: x509.Certificate) -> list[str]:
    """DNS names in the Subject Alternative Name extension, in certificate
    order; empty if the certificate has no SAN extension."""
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except x509.ExtensionNotFound:
        return []
    return list(san.get_values_for_type(x509.DNSName))


def _first_common_name(name: x509.Name) -> Optional[str]:
    common_names = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return common_names[0].value if common_names else None


def lookup_certificate_identity(ja4x: str, reference_table) -> Optional[dict]:
    """Match a JA4X value against the reference table. Deferred to the
    reference table (Week 4, second half). OPTIONAL enrichment path only --
    never called from the core detection path, same architecture boundary as
    every other lookup_*_identity function in this codebase."""
    return reference_lookup(reference_table, "ja4x", ja4x)


# Names for the common certificate signature OIDs (the RFC 3279 / 4055 /
# 5758 / 8410 spellings, same as OpenSSL and `cryptography` print). Public
# data only: no reliance on `cryptography`'s private name table.
SIGNATURE_ALGORITHM_NAMES = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
    "2.16.840.1.101.3.4.3.2": "dsa-with-sha256",
}


def describe_signature_algorithm(cert: x509.Certificate) -> Optional[str]:
    """The certificate's signature algorithm by name ("sha256WithRSAEncryption",
    "ecdsa-with-SHA256", ...), or its dotted OID when `cryptography` has no
    name for it. Display only (spec section 6) -- no check judges it."""
    try:
        oid = cert.signature_algorithm_oid
    except Exception:  # malformed / unsupported encoding
        return None
    return SIGNATURE_ALGORITHM_NAMES.get(oid.dotted_string, oid.dotted_string)


def describe_public_key(cert: x509.Certificate) -> Optional[str]:
    """"RSA-2048", "EC-secp256r1", "Ed25519", "Ed448", "DSA-2048"; None for
    any other (or unparseable) key type. Display only."""
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    try:
        key = cert.public_key()
    except Exception:
        return None
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA-{key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC-{key.curve.name}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA-{key.key_size}"
    return None
