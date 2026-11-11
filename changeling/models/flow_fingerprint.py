"""
FlowFingerprint -- the single record that pulls every layer's fingerprint for
ONE flow together into one structure.

This is the object Week 5's consistency-checking logic (consistency.py,
scoring.py, spoofing_detector.py) will take as input. Building it is pure
composition: it calls the extract_* functions already built in Weeks 2-4 and
collects their results -- it adds no new protocol parsing of its own, and
(like every core-detection-path module) it never imports anything from
changeling/reference/ or touches a database/reference table. That's what makes it
safe to sit on the core, database-free side of the architecture boundary.

Every field is Optional and defaults to None/empty -- a real capture is
rarely "complete" (a flow might be UDP with no TCP layer, TLS 1.3 with no
visible certificate, HTTP/2 with no readable Host header, etc.), and a
missing field here is meaningful information for Week 5, not an error to
paper over.
"""

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Optional


@dataclass
class FlowFingerprint:
    flow_id: str
    protocol: str          # "tcp" | "udp" -- plain string so this stays a pure data record
    captured_at: datetime
    src_ip: str = ""        # the ORIGINATOR's IP (see Flow's own docstring) -- i.e. the
    dst_ip: str = ""        # client, for a normal client-initiated connection. Needed
                             # for Week 6 session grouping; never used alone as an
                             # identity signal (see session_grouping.py's module docstring).
    # Originator / responder ports. Display and CSV export only (spec 15); no
    # check reads them. None when the record was built without a Flow.
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    # --- Transport layer (TCP only) ---
    ja4t: Optional[str] = None

    # --- TLS layer ---
    # TCP+TLS flows populate ja4 and a "t..." ja4s; QUIC flows populate ja4q
    # instead of ja4 (the ClientHello is carried inside QUIC's Initial packet,
    # fingerprinted separately -- see quic_fingerprint.py) and a "q..." ja4s
    # from the server's Initial packet when it was captured.
    ja4: Optional[str] = None
    ja4s: Optional[str] = None
    ja4q: Optional[str] = None
    tls_version_code: Optional[str] = None
    sni: Optional[str] = None
    is_legacy_tls: bool = False
    # alpn_offered: what the CLIENT asked for (ClientHello, a wishlist, not
    # binding). alpn_selected: what the SERVER actually agreed to
    # (ServerHello, authoritative -- this is the one that must match what
    # actually happens next on the wire). Week 5's strongest check compares
    # alpn_selected against the HTTP layer actually observed.
    alpn_offered: Optional[list[str]] = None
    alpn_selected: Optional[str] = None

    # --- HTTP layer ---
    http_version_family: str = "unknown"   # "http1" | "http2" | "http3" | "unknown"
    ja4h: Optional[str] = None
    ja4h2: Optional[str] = None
    http_host_header: Optional[str] = None
    user_agent: Optional[str] = None

    # --- Certificate layer ---
    # Only ever populated for a plaintext (TLS 1.2-or-earlier) Certificate
    # message -- expected to stay None on TLS 1.3 flows. See
    # x509_fingerprint.py's module docstring for why.
    ja4x: Optional[str] = None
    cert_is_self_signed: Optional[bool] = None
    cert_is_expired: Optional[bool] = None
    # Connection time minus the certificate's notBefore, in seconds
    # (negative = presented before it was valid).
    cert_age_seconds: Optional[float] = None
    cert_subject_common_name: Optional[str] = None
    # DNS names from the Subject Alternative Name extension. This, not the CN,
    # is what clients actually match a hostname against (RFC 6125); modern
    # certificates often omit the CN or list the requested host only here.
    cert_san_dns_names: Optional[list[str]] = None
    # Issuer distinguished name (RFC 4514 string) and SHA-256 of the leaf's
    # DER bytes. Used only by the SESSION check
    # certificates_not_minted_on_the_fly (session_checks.py), which needs to
    # tell "two different certificates from one issuer" apart from "the same
    # certificate presented twice".
    cert_issuer: Optional[str] = None
    cert_sha256: Optional[str] = None
    # Signature algorithm name (e.g. "sha256WithRSAEncryption", dotted OID when
    # cryptography has no name for it) and public key description ("RSA-2048",
    # "EC-secp256r1", "Ed25519"). Display/CSV only (spec 6); no check uses them.
    cert_signature_algorithm: Optional[str] = None
    cert_public_key: Optional[str] = None
    # Certificate chain (fingerprinting/cert_chain.py): does the server's
    # chain reach a trusted root? Status is "trusted", "unknown_root",
    # "incomplete", "bad_signature", "expired_chain" or "unverifiable"; None =
    # no result (no visible certificate list, a self-signed leaf, a damaged
    # list, or no root store). `cert_chain_end` names where a failed path
    # stopped; `cert_chain_sent` counts the certificates the server sent, leaf
    # included. The root list's version and date (ISO) are recorded beside
    # every result because the answer depends on which list was used. Read by
    # certificate_chains_to_trusted_root.
    cert_chain_status: Optional[str] = None
    cert_chain_end: Optional[str] = None
    cert_chain_sent: Optional[int] = None
    root_store_version: Optional[str] = None
    root_store_date: Optional[str] = None

    # --- Visible-layer handshake detail (for the database-free checks that
    # work WITHOUT decryption). Raw wire lists, GREASE values kept, original
    # order. client_* come from the ClientHello (TCP or QUIC), server_* from
    # the ServerHello.
    client_cipher_suites: Optional[list[int]] = None
    client_extension_types: Optional[list[int]] = None
    client_supported_versions: Optional[list[int]] = None
    client_supported_groups: Optional[list[int]] = None
    client_signature_algorithms: Optional[list[int]] = None
    server_cipher_suite: Optional[int] = None
    server_selected_version: Optional[int] = None   # supported_versions ext, else legacy_version
    server_extension_types: Optional[list[int]] = None

    # --- Network layer ---
    # Distinct IP TTL / hop-limit values on the CLIENT's packets, in order of
    # first appearance. One value is normal; several mean packets claiming
    # to be this client came from different network distances.
    originator_ttls: Optional[list[int]] = None
    originator_packet_count: int = 0

    # --- Capture-level context ---
    # A/AAAA answers this client received in the SAME capture for the name
    # in its SNI (dns_correlation.py). None = no such lookup observed.
    # Only answers still FRESH (DNS TTL running) when the connection started.
    dns_answers_for_sni: Optional[list[str]] = None
    # Every address THIS client got for that name anywhere in the capture
    # (any time, expired too) -- connecting to one of them is fine even when
    # its latest fresh answer differed (cached answers). Other clients'
    # answers are excluded so forged replies to them can't launder a flow.
    dns_addresses_for_name: Optional[list[str]] = None

    # True when the HTTP / ALPN / TLS 1.3 certificate fields were recovered
    # by decrypting with a TLS key log (tls_decrypt.py) rather than read in
    # plaintext.
    decrypted: bool = False

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly representation (datetime -> ISO 8601 string) -- used
        by the audit log (Week 8) and anywhere else this needs to leave
        Python's type system."""
        data = asdict(self)
        data["captured_at"] = self.captured_at.isoformat()
        return data

    @property
    def has_tls_layer(self) -> bool:
        return self.ja4 is not None or self.ja4q is not None

    @property
    def has_http_layer(self) -> bool:
        return self.ja4h is not None or self.ja4h2 is not None

    @property
    def has_certificate_layer(self) -> bool:
        return self.ja4x is not None