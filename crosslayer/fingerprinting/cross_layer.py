"""
Section 8 — Cross-Layer Fingerprint Extraction.
Extracts every applicable fingerprint together for a single flow. All fingerprints
MUST belong to the same flow/connection before they are compared downstream.

Extended beyond the original JA4/JA4T/JA4H set to cover:
  - JA4S  (server-side TLS, from tls_fingerprint.py)  — MITM/relay detection
  - JA4X  (certificate structure, from x509_fingerprint.py) — catches well-crafted fake certs
  - JA4Q  (QUIC/HTTP-3, from quic_fingerprint.py) — covers non-TCP browser traffic
  - JA4H2 (HTTP/2 frame-level, from http_fingerprint.py) — covers h2 traffic JA4H under-serves

A flow that negotiates QUIC skips the TCP/JA4T layer entirely (no TCP handshake to
analyze). The transport routing itself lives in bundle.build_flow_fingerprint();
this module is the "just the fingerprints" view of that same record.
"""

from crosslayer.fingerprinting.bundle import build_flow_fingerprint
from crosslayer.models.flow import Flow

FINGERPRINT_FIELDS = ("ja4", "ja4t", "ja4s", "ja4h", "ja4h2", "ja4x", "ja4q")


def extract_all_fingerprints(flow: Flow) -> dict[str, str]:
    """Return the full applicable fingerprint set for one flow: ja4, ja4t, ja4h
    (or ja4h2), ja4s, ja4x, and ja4q where the transport is QUIC instead of TCP.

    Only fingerprints that could actually be computed are included, so the
    keys present ARE the set of layers applicable to (and observed in) this
    flow -- e.g. a QUIC flow never has "ja4t", a TLS 1.3 flow never has "ja4x".
    """
    bundle = build_flow_fingerprint(flow)
    return {name: getattr(bundle, name) for name in FINGERPRINT_FIELDS if getattr(bundle, name) is not None}
