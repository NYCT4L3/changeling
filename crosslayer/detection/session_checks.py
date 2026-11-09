"""
Session-level consistency checks -- facts that only exist ACROSS the flows of
one session, so they can't be one of the per-flow checks in consistency.py.

This is the second deliberate exception to "checks compare facts within one
FlowFingerprint" (CLAUDE.md invariant 6), next to session drift. It still
compares only facts from the SAME capture and the SAME session (IP + client
stack fingerprint), never stored traffic or an outside list, so it stays on
the core, database-free side: no import from crosslayer.reference, crosslayer.storage or
crosslayer.explanation (tests/test_session_checks.py scans for that).

Check: certificates_not_minted_on_the_fly (moderate, layer "certificate")
--------------------------------------------------------------------------
A TLS-intercepting proxy (mitmproxy, Burp, corporate TLS inspection,
antivirus HTTPS scanning, malware) mints a leaf certificate for each host the
moment the client asks for it, with notBefore = "now - fixed backdate"
(mitmproxy: 2 days). Each leaf is CA-signed with the right SAN, so every
per-flow certificate check passes and, without chain validation, nothing
inside one flow contradicts it (verified on a real mitmproxy capture,
CLAUDE.md change log 19).

Across flows, the minting leaves a trace no real CA produces: different
leaves from ONE issuer whose ages at connection time are all equal, while
their notBefore dates move forward with the connection times.

Why both conditions (found on real Chrome browsing, not theory): CAs issue in
batches. Google Trust Services gave www.google.com and accounts.google.com
notBefores 1 s apart, and Chrome opened both at the same instant, so their
AGES matched within 1 s. Equal ages alone would flag ordinary browsing. A
batch shares its notBefore, so its ages only line up when the connections are
simultaneous, and then the notBefore spread equals the age spread. Minting
gives equal ages with notBefores that spread as the connections do. Requiring
notBefore spread >= MINTED_MIN_NOT_BEFORE_SPREAD_SECONDS (1.5 s), which is more
than the age tolerance (1 s), rules out the batch case logically. What's left
is coincidence: 3+ unrelated certificates whose issue-time gaps match the
connection gaps to within a second.

Applicability: some issuer must have >= MINTED_MIN_CERTIFICATES (3) DISTINCT
leaves (by SHA-256) in the session. Identical leaves are counted once, so a
multi-SAN certificate seen for several names doesn't count as several.

Evasion (the attacker's view):
  - Jitter or randomize notBefore per leaf, or pre-mint and cache leaves
    (mitmproxy caches per host, but every NEW host is minted live).
  - Use a different issuer DN per leaf (several intermediate CAs).
  - Keep a session to fewer than 3 hosts, or open them all within 1.5 s.
Legitimate triggers: corporate TLS inspection and antivirus HTTPS scanning.
Those really ARE interception, so the alert is accurate even when it's
benign. That's why it's moderate (SUSPICIOUS), not critical.

Measured: mitmproxy capture -> 4 leaves, age spread 0.48 s, notBefore spread
2.0 s -> fails. Real Chromium browsing (71 certificates, 10 issuers with 2+
leaves) -> passes.
"""

from datetime import timedelta
from typing import Callable

from crosslayer.detection.consistency import CheckResult
from crosslayer.models.flow_fingerprint import FlowFingerprint
from crosslayer.models.session import Session

MINTED_MIN_CERTIFICATES = 3
MINTED_AGE_TOLERANCE_SECONDS = 1.0
MINTED_MIN_NOT_BEFORE_SPREAD_SECONDS = 1.5


def _distinct_leaves(session: Session) -> dict[str, list[FlowFingerprint]]:
    """issuer -> the first flow (by time) that presented each distinct leaf."""
    first_by_leaf: dict[str, FlowFingerprint] = {}
    for bundle in sorted(session.flows, key=lambda b: b.captured_at):
        if bundle.cert_sha256 and bundle.cert_issuer and bundle.cert_age_seconds is not None:
            first_by_leaf.setdefault(bundle.cert_sha256, bundle)
    by_issuer: dict[str, list[FlowFingerprint]] = {}
    for bundle in first_by_leaf.values():
        by_issuer.setdefault(bundle.cert_issuer, []).append(bundle)
    return by_issuer


def _not_before(bundle: FlowFingerprint) -> float:
    """notBefore as a POSIX timestamp, rebuilt from capture time - age."""
    return (bundle.captured_at - timedelta(seconds=bundle.cert_age_seconds)).timestamp()


def _minted_cluster(leaves: list[FlowFingerprint]) -> list[FlowFingerprint]:
    """The largest set of leaves whose ages sit within the tolerance AND whose
    notBefores spread at least the minimum; [] if none. Any qualifying set lies
    inside some maximal age window, and widening a window can only widen its
    notBefore spread, so checking the maximal windows is enough."""
    ordered = sorted(leaves, key=lambda b: b.cert_age_seconds)
    best: list[FlowFingerprint] = []
    start = 0
    for end in range(len(ordered)):
        while ordered[end].cert_age_seconds - ordered[start].cert_age_seconds > MINTED_AGE_TOLERANCE_SECONDS:
            start += 1
        window = ordered[start:end + 1]
        if len(window) < MINTED_MIN_CERTIFICATES or len(window) <= len(best):
            continue
        not_befores = [_not_before(b) for b in window]
        if max(not_befores) - min(not_befores) >= MINTED_MIN_NOT_BEFORE_SPREAD_SECONDS:
            best = window
    return best


def check_certificates_not_minted_on_the_fly(session: Session) -> CheckResult:
    name = "certificates_not_minted_on_the_fly"
    by_issuer = _distinct_leaves(session)
    candidates = {issuer: leaves for issuer, leaves in by_issuer.items()
                  if len(leaves) >= MINTED_MIN_CERTIFICATES}
    if not candidates:
        return CheckResult(
            name, applicable=False, passed=True, severity="moderate", layers=("certificate",),
            detail=(f"No issuer presented {MINTED_MIN_CERTIFICATES}+ different leaf certificates in this "
                    "session; nothing to compare."))

    for issuer, leaves in sorted(candidates.items()):
        cluster = _minted_cluster(leaves)
        if not cluster:
            continue
        ages = [b.cert_age_seconds for b in cluster]
        not_befores = [_not_before(b) for b in cluster]
        hosts = [b.sni or b.cert_subject_common_name or "?" for b in cluster]
        return CheckResult(
            name, applicable=True, passed=False, severity="moderate", layers=("certificate",),
            detail=(f"{len(cluster)} different leaf certificates from issuer '{issuer}' "
                    f"({', '.join(hosts)}) were each {min(ages) / 3600:.1f} h old when presented "
                    f"(spread {max(ages) - min(ages):.2f} s), while their notBefore dates are "
                    f"{max(not_befores) - min(not_befores):.1f} s apart and follow the connection times: "
                    "they were minted at connection time, which is what a TLS-intercepting proxy does."),
            evidence={
                "issuer": issuer,
                "hosts": hosts,
                "flow_ids": [b.flow_id for b in cluster],
                "age_seconds": ages,
                "age_spread_seconds": max(ages) - min(ages),
                "not_before_spread_seconds": max(not_befores) - min(not_befores),
                "age_tolerance_seconds": MINTED_AGE_TOLERANCE_SECONDS,
                "min_not_before_spread_seconds": MINTED_MIN_NOT_BEFORE_SPREAD_SECONDS,
            })

    counts = {issuer: len(leaves) for issuer, leaves in candidates.items()}
    return CheckResult(
        name, applicable=True, passed=True, severity="moderate", layers=("certificate",),
        detail=("Leaf certificates sharing an issuer have unrelated ages; none look minted at "
                f"connection time ({', '.join(f'{n} from {i}' for i, n in sorted(counts.items()))})."),
        evidence={"leaves_per_issuer": counts})


SESSION_CHECKS: tuple[Callable[[Session], CheckResult], ...] = (
    check_certificates_not_minted_on_the_fly,
)


def run_session_checks(session: Session) -> list[CheckResult]:
    return [check(session) for check in SESSION_CHECKS]
