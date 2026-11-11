"""
Week 10 -- explanation layer.

Turns a SessionResult into plain-language reasons a human can read and an
examiner can check. Every reason is built from what the detector ACTUALLY
recorded (failed checks' detail strings, drift events); nothing is invented.
The only static text is the "why it matters" gloss per check, below.

Core path: never imports changeling.reference.
"""

from dataclasses import dataclass

from typing import Iterable, Optional

from changeling.detection.session_grouping import unattributed_reason
from changeling.detection.session_scoring import SessionResult
from changeling.models.flow_fingerprint import FlowFingerprint

WHY_IT_MATTERS = {
    "alpn_matches_observed_http_version":
        "The TLS handshake agreed on one HTTP version but the client spoke another; a real browser never does this (RFC 7301).",
    "sni_matches_host_header":
        "The site named in the TLS handshake differs from the site requested over HTTP, which a genuine client does not do.",
    "certificate_cn_matches_requested_host":
        "The server certificate is issued for a different host than the one requested.",
    "tls_version_consistent_with_claimed_browser":
        "The client claims to be a modern browser but negotiated legacy TLS that current browsers no longer use.",
    "certificate_is_trustworthy":
        "The certificate is self-signed or expired; unusual, though not by itself proof of impersonation.",
    "server_choice_within_client_offer":
        "A real server can only pick from what the client offered; a ServerHello outside the offer answers a "
        "different handshake, the mark of a relay/MITM or a forged exchange.",
    "tls13_offer_is_coherent":
        "The ClientHello advertises TLS 1.3 without what TLS 1.3 needs to complete; real TLS stacks don't send "
        "hellos they can't finish, assembled or mutated ones do.",
    "grease_usage_is_consistent":
        "GREASE appears in only part of the ClientHello; TLS stacks that GREASE do it throughout, so this hints "
        "at a hello copied together from pieces.",
    "client_ttl_is_stable":
        "Packets claiming to be the same client arrived from different network distances, so not all of them "
        "came from the same machine.",
    "sni_destination_matches_dns":
        "The client looked this site up and then connected somewhere else while naming that site in its SNI, "
        "the domain-fronting pattern.",
    "client_os_consistent_across_layers":
        "The client's own TCP/IP stack belongs to a different operating system than its User-Agent or TLS stack "
        "claims; impersonation tools copy the browser layers but their kernel still writes TCP. (Privacy browsers "
        "that report a fake platform and TCP-terminating proxies can also cause this.)",
    "tcp_options_match_ttl":
        "The client's TCP options and its starting TTL belong to different operating systems, but one kernel "
        "writes both; one of them was changed to look like another OS. (Routers that rewrite TTLs to hide "
        "tethering can also cause this.)",
    "certificate_was_not_freshly_issued":
        "The server's certificate was issued within the last day (or isn't valid yet). Established sites "
        "rarely present brand-new certificates; throwaway attack infrastructure and interception proxies "
        "often do. A weak signal: every real site is in its first day right after a renewal.",
    "certificate_chains_to_trusted_root":
        "The server's certificate could not be traced, signature by signature, to a certificate authority "
        "the public trusts. That's what a TLS-intercepting proxy or a forged certificate looks like: the "
        "name and dates can be copied, a public authority's signature cannot. Corporate TLS inspection and "
        "antivirus HTTPS scanning cause this too (they are interception), and so does a misconfigured "
        "server that leaves out its intermediate certificate.",
    "certificates_not_minted_on_the_fly":
        "Several different certificates from one issuer were all exactly the same age when presented, so "
        "each was created at the moment the client connected. That's what a TLS-intercepting proxy does "
        "(it mints a certificate per site); real CAs issue certificates ahead of time. Corporate TLS "
        "inspection and antivirus HTTPS scanning also do this, and they are interception too.",
}

DRIFT_WHY = (
    "The same device (same IP, TCP and TLS fingerprint) changed identity mid-session; "
    "a real browser keeps its User-Agent and HTTP fingerprint stable."
)

HEADLINES = {
    "CONSISTENT": "No contradictions found: every layer we could observe agrees.",
    "UNCERTAIN": "Not enough observable evidence to judge either way.",
    "SUSPICIOUS": "Some layers disagree with each other; this needs review.",
    "FLAGGED": "Strong contradictions between layers; likely impersonation.",
}


@dataclass(frozen=True)
class Reason:
    source: str      # check name or "drift:<field>"
    flow_id: str     # for a session check: the first flow it cites ("session" if none)
    observed: str    # what the detector recorded
    why: str         # static gloss


@dataclass(frozen=True)
class Explanation:
    session_id: str
    verdict: str
    headline: str
    reasons: tuple[Reason, ...]
    # Plain-language narrative written by the LLM layer (changeling/explanation/
    # llm_explainer.py); empty for the rule-based explanation. The verdict,
    # headline and reasons above always come from the detector, never the LLM.
    narrative: str = ""
    recommended_action: str = ""
    source: str = "rules"      # "rules" | "llm"

    def to_text(self) -> str:
        lines = [f"Session {self.session_id}: {self.verdict}", f"  {self.headline}"]
        if self.narrative:
            lines.append(f"  {self.narrative}")
        if self.recommended_action:
            lines.append(f"  Next step: {self.recommended_action}")
        for r in self.reasons:
            lines.append(f"  - [{r.source}] flow {r.flow_id}: {r.observed}")
            lines.append(f"      why it matters: {r.why}")
        return "\n".join(lines)


def explain_session(result: SessionResult) -> Explanation:
    reasons = []
    for judgement in result.flow_judgements:
        for check in judgement.checks:
            if check.applicable and not check.passed:
                reasons.append(Reason(
                    source=check.check_name, flow_id=judgement.flow_id, observed=check.detail,
                    why=WHY_IT_MATTERS.get(check.check_name, "These two facts about one flow should agree."),
                ))
    for check in result.session_checks:
        if check.applicable and not check.passed:
            flow_ids = check.evidence.get("flow_ids") or ["session"]
            reasons.append(Reason(
                source=check.check_name, flow_id=flow_ids[0], observed=check.detail,
                why=WHY_IT_MATTERS.get(check.check_name, "These facts about one session should agree."),
            ))
    for drift in result.drift_events:
        reasons.append(Reason(
            source=f"drift:{drift.field_name}", flow_id=drift.flow_id, observed=drift.detail, why=DRIFT_WHY,
        ))
    return Explanation(
        session_id=result.session_id, verdict=result.verdict,
        headline=HEADLINES[result.verdict], reasons=tuple(reasons),
    )

_UNATTRIBUTED_TEXT = {
    "not_tls": "carried no TLS or QUIC handshake (not web traffic, so there is nothing for the checks to compare)",
    "midstream": "began mid-connection (neither the TCP nor the TLS handshake was captured)",
}


def unattributed_note(bundles: Iterable[FlowFingerprint]) -> Optional[str]:
    """One sentence for the CLI and GUI saying how many flows were left out of
    every session and why, split by session_grouping.unattributed_reason().
    None when every flow was grouped. Display only."""
    bundles = list(bundles)
    counts: dict[str, int] = {}
    for bundle in bundles:
        reason = unattributed_reason(bundle)
        if reason is not None:
            counts[reason] = counts.get(reason, 0) + 1
    if not counts:
        return None
    parts = [f"{counts[r]} {_UNATTRIBUTED_TEXT[r]}" for r in _UNATTRIBUTED_TEXT if r in counts]
    return f"{sum(counts.values())} of {len(bundles)} flows were not judged: " + "; ".join(parts) + "."
