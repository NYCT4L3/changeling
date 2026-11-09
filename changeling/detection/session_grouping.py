"""
Section 12 -- shared-IP handling + session grouping (Week 6).

Still core detection path: everything here compares a session's own flows
against EACH OTHER, never against external data. No import from
changeling.reference anywhere in this file -- same boundary as consistency.py,
scoring.py, and spoofing_detector.py.

Two jobs:
  1. group_into_sessions() -- decide which flows plausibly belong to the
     same real client. The key insight (and the actual "shared-IP handling"
     this week is named for): IP address alone is never enough, because
     NAT/VPN/proxy users share one IP across many unrelated real devices.
     The grouping key is IP + the client's own TCP/TLS fingerprint (JA4T +
     JA4 or JA4Q) -- two different laptops behind the same office NAT will
     almost always disagree on at least one of those, so they correctly end
     up in separate sessions despite sharing an address.
  2. detect_session_drift() -- once flows ARE grouped into one session,
     check whether anything else about that session changes partway through
     that shouldn't. A session hijacker riding an existing connection with a
     different real client will usually keep matching the fields used to
     GROUP the session (they're not forging TCP/TLS from scratch mid-flow)
     but give themselves away on fields that weren't part of the grouping
     key -- User-Agent, the HTTP fingerprint.
"""

import hashlib
from dataclasses import dataclass
from typing import Optional

from changeling.models.flow_fingerprint import FlowFingerprint
from changeling.models.session import Session


def session_key(bundle: FlowFingerprint) -> Optional[tuple[str, str, str]]:
    """Builds the (src_ip, JA4T, client TLS fingerprint) grouping key for one
    flow. Returns None when the flow doesn't carry enough identity signal to
    be safely grouped at all (e.g. a TCP-only flow with no TLS ever
    observed) -- such flows are deliberately left OUT of session grouping
    entirely rather than guessed into some default bucket, since a wrong
    guess here is exactly the kind of thing that would undermine the
    project's own claims.

    QUIC flows have no TCP handshake, so they can never carry a JA4T. For
    them the key is (src_ip, "", JA4Q) -- JA4Q alone is the client-side
    stack signal, and the empty TCP slot keeps QUIC sessions from ever
    merging with TCP sessions. Without this, every QUIC flow was silently
    excluded from judgement."""
    client_tls_fingerprint = bundle.ja4 or bundle.ja4q
    if not bundle.src_ip or not client_tls_fingerprint:
        return None
    if bundle.ja4 and not bundle.ja4t:
        return None  # TCP+TLS flow whose handshake wasn't captured -- not enough identity
    return (bundle.src_ip, bundle.ja4t or "", client_tls_fingerprint)


def unattributed_reason(bundle: FlowFingerprint) -> Optional[str]:
    """Why session_key() returned None for this flow, or None when it didn't.
    Used only for the user-facing "not judged" note, so it must mirror
    session_key() exactly (tests/test_session_grouping.py checks both agree).

      "not_tls"   -- no TLS ClientHello and no QUIC Initial, although the flow
                     itself was seen from its start (a TCP SYN, i.e. a JA4T) or
                     is UDP (no handshake to miss). Plaintext / non-web traffic,
                     e.g. Wireshark's ancp.pcap: nothing for the checks to compare.
      "midstream" -- everything else: neither the SYN nor a ClientHello (the
                     capture began mid-connection), a ClientHello whose SYN was
                     missed, or no identifiable client address.

    Before this split the note blamed "no handshake observed" for both, which
    was wrong for a plaintext flow with a complete TCP handshake.

    Both functions are duck-typed: anything with src_ip / ja4 / ja4q / ja4t /
    protocol works, so the display layer can call this on a stored FlowRow."""
    if session_key(bundle) is not None:
        return None
    if bundle.src_ip and not (bundle.ja4 or bundle.ja4q) and (bundle.ja4t or bundle.protocol == "udp"):
        return "not_tls"
    return "midstream"


def _make_session_id(key: tuple[str, str, str]) -> str:
    raw = "|".join(key)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def group_into_sessions(bundles: list[FlowFingerprint]) -> list[Session]:
    """Groups a list of flow bundles into sessions. Two flows land in the
    same Session only when they share BOTH the same source IP and the same
    client-side TCP+TLS fingerprint -- this is what keeps different real
    devices behind one shared/NAT'd IP correctly separated, mirroring the
    same discipline Flow's own 5-tuple identity already enforces one layer
    down (see flow.py's module docstring)."""
    sessions_by_key: dict[tuple[str, str, str], Session] = {}

    for bundle in bundles:
        key = session_key(bundle)
        if key is None:
            continue

        session = sessions_by_key.get(key)
        if session is None:
            session = Session(
                session_id=_make_session_id(key),
                src_ip=key[0],
                client_tcp_fingerprint=key[1],
                client_tls_fingerprint=key[2],
            )
            sessions_by_key[key] = session
        session.add_flow(bundle)

    return list(sessions_by_key.values())


# ---------------------------------------------------------------------------
# drift detection
# ---------------------------------------------------------------------------

@dataclass
class DriftEvent:
    session_id: str
    flow_id: str            # the later flow where the drift was observed
    field_name: str
    baseline_value: Optional[str]
    observed_value: Optional[str]
    detail: str


def detect_session_drift(session: Session) -> list[DriftEvent]:
    """Compares every flow in the session AFTER the first one against that
    first flow (the session's "baseline") on fields that were NOT part of
    the grouping key. A mismatch here means: this session's TCP/TLS
    fingerprint has stayed consistent (that's what kept it grouped as one
    session), but something about the client's self-reported identity or
    HTTP-layer behavior changed partway through anyway -- a credible sign of
    session hijacking (an attacker riding an existing connection/cookie)
    rather than an actual device change, since a real device change would
    also have changed JA4T/JA4 and landed in a different session entirely.

    Returns an empty list for a session with fewer than 2 flows -- there's
    nothing to compare drift against yet.
    """
    if session.flow_count < 2:
        return []

    flows_in_order = sorted(session.flows, key=lambda f: f.captured_at)
    baseline = flows_in_order[0]
    events: list[DriftEvent] = []

    for flow in flows_in_order[1:]:
        if baseline.user_agent is not None and flow.user_agent is not None and baseline.user_agent != flow.user_agent:
            events.append(DriftEvent(
                session_id=session.session_id, flow_id=flow.flow_id, field_name="user_agent",
                baseline_value=baseline.user_agent, observed_value=flow.user_agent,
                detail="User-Agent changed mid-session despite the TCP/TLS fingerprint that defines this session staying the same.",
            ))

        # HTTP drift uses JA4H2 (HTTP/2 SETTINGS + pseudo-header order), not
        # JA4H. JA4H describes one REQUEST: method, cookies, Referer, header
        # count and language all change between a page load, an XHR and an
        # image fetch, so one real Chrome session had 32 different JA4H values
        # in the labeled real captures. JA4H2 is set by the client's HTTP stack,
        # so it was identical on every flow of every real session, and it
        # changes only if another program is riding the same TCP/TLS fingerprint.
        if baseline.ja4h2 is not None and flow.ja4h2 is not None and baseline.ja4h2 != flow.ja4h2:
            events.append(DriftEvent(
                session_id=session.session_id, flow_id=flow.flow_id, field_name="ja4h2",
                baseline_value=baseline.ja4h2, observed_value=flow.ja4h2,
                detail="HTTP/2 fingerprint (SETTINGS and pseudo-header order) changed mid-session.",
            ))

    return events