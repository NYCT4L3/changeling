"""
Section 9 -- Cross-layer consistency checks. THIS IS THE PROJECT'S CORE CLAIM.

Every function in this file compares two facts that both came from the SAME
FlowFingerprint -- never a fact from this flow against a stored table of
"what a real browser looks like." That's the hard rule (one documented,
narrow exception: check_client_os_consistent_across_layers translates layers
into an OS family via the sourced table in os_stack_table.py -- it still
compares this flow's layers with each other, never with stored traffic), and it's what makes
"this project doesn't use a database to compare, it compares layers and
flags accordingly" mechanically true rather than just a sentence in a
report: nothing in this file imports from changeling/reference/, and nothing here
CAN import from it without breaking that sentence in an obviously visible
way (see spoofing_detector.py's module docstring for how that boundary is
enforced).

A "check" here answers one question: do two layers of this flow agree with
each other? It does NOT decide whether that disagreement is suspicious --
that judgment, including how much weight each kind of disagreement deserves,
belongs to scoring.py. This file only establishes facts.

Each check returns a CheckResult with:
  - applicable:  False if the flow didn't have the data this check needs
                 (e.g. no certificate was visible, no User-Agent header).
                 An inapplicable check contributes NOTHING to the score --
                 it's not treated as a pass OR a fail, because we have no
                 evidence either way. This is where the UNCERTAIN verdict
                 ultimately comes from: enough inapplicable checks means not
                 enough evidence to call a flow consistent OR flag it.
  - passed:      only meaningful when applicable=True. True = the two
                 layers agree. False = they contradict each other.
  - severity:    "critical" | "moderate" | "minor" -- scoring.py's input,
                 not a verdict in itself.
  - detail:      human-readable explanation, for the audit log and the
                 explanation layer (Week 10) -- written so a non-expert
                 reading it later understands exactly what was compared.
"""

import datetime
import ipaddress
from dataclasses import dataclass, field, replace
from typing import Any

from changeling.detection.os_stack_table import (
    tcp_options_vs_ttl,
    tcp_os_family,
    tls_stack_os_family,
    user_agent_os_family,
)
from changeling.fingerprinting.tls_parser import is_grease
from changeling.models.flow_fingerprint import FlowFingerprint

Severity = str  # "critical" | "moderate" | "minor"


@dataclass
class CheckResult:
    check_name: str
    applicable: bool
    passed: bool
    severity: Severity
    detail: str
    # Which layers this check compared (filled by run_all_checks from
    # CHECK_LAYERS) -- scoring.py uses them for per-layer weights, the report
    # and results database use them to say "TLS disagreed with HTTP".
    layers: tuple[str, ...] = ()
    # Structured facts behind `detail` (values compared, violations found),
    # JSON-serializable. This is what the LLM explanation layer reads.
    evidence: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Check 1 -- ALPN vs observed HTTP version (strongest check: a protocol RULE,
# not a heuristic)
# ---------------------------------------------------------------------------

_ALPN_TO_HTTP_FAMILY = {
    "h2": "http2",
    "http/1.1": "http1",
    "http/1.0": "http1",
    "h3": "http3",
}


def check_alpn_matches_observed_http_version(bundle: FlowFingerprint) -> CheckResult:
    """During the TLS handshake, the SERVER's ALPN selection (ServerHello,
    not the client's wishlist) is a binding commitment to which HTTP version
    comes next -- this is RFC 7301, not convention. If the server agreed to
    "h2" but what actually follows on the wire is plain HTTP/1.1 text (or
    the reverse), that's not a suspicious pattern -- it's a flow that
    violates its own negotiated protocol. No external knowledge needed: the
    promise and the behavior are both right there in the same flow.

    QUIC flows: the server's ALPN is in EncryptedExtensions (Handshake
    packets) and the requests in 1-RTT packets, so this applies only when
    the flow was decrypted with a key log. "http3" is otherwise just the
    default label for any QUIC flow, not an observation, and is not judged.
    """
    name = "alpn_matches_observed_http_version"

    observed = bundle.http_version_family in ("http1", "http2") or (
        bundle.http_version_family == "http3" and bundle.decrypted)
    if bundle.alpn_selected is None or not observed:
        return CheckResult(name, applicable=False, passed=True, severity="critical",
                            detail="No negotiated ALPN value and/or no observed HTTP/1.x or HTTP/2 traffic to compare it against.")

    expected_family = _ALPN_TO_HTTP_FAMILY.get(bundle.alpn_selected.lower())
    if expected_family is None:
        # An ALPN value we don't recognize (e.g. a niche protocol) -- we
        # have no basis to judge it, so this stays inapplicable rather than
        # guessing.
        return CheckResult(name, applicable=False, passed=True, severity="critical",
                            detail=f"Server selected an unrecognized ALPN value ({bundle.alpn_selected!r}); no basis for comparison.")

    passed = expected_family == bundle.http_version_family
    detail = (
        f"Server negotiated ALPN={bundle.alpn_selected!r} (implying {expected_family}), "
        f"and the observed HTTP traffic was {bundle.http_version_family}."
    )
    return CheckResult(name, applicable=True, passed=passed, severity="critical", detail=detail)


# ---------------------------------------------------------------------------
# Check 2 -- SNI vs HTTP Host header
# ---------------------------------------------------------------------------

def _strip_port(host_header: str) -> str:
    # "example.com:8443" -> "example.com"; IPv6 literals ("[::1]:443") are
    # left as-is rather than mishandled by a naive split.
    if host_header.startswith("["):
        return host_header
    return host_header.split(":", 1)[0]


def check_sni_matches_host_header(bundle: FlowFingerprint) -> CheckResult:
    """The TLS handshake's SNI says which site the client is trying to
    reach, BEFORE anything is encrypted. The HTTP Host header says which
    site the client is actually requesting, AFTER the encrypted tunnel is
    up. For an ordinary, honest client these are the same value -- that's
    the whole reason SNI exists (so the server can pick the right
    certificate before decryption). A mismatch is the classic domain-
    fronting / SNI-spoofing signature.

    Known legitimate exception (documented, not silently ignored): some CDN
    configurations intentionally route by a front domain's SNI while the
    Host header carries the real backend hostname. This check reports the
    FACT of a mismatch; it does not assume malice -- that's scoring.py and
    ultimately the UNCERTAIN verdict band's job to weigh alongside everything
    else.
    """
    name = "sni_matches_host_header"

    if bundle.sni is None or bundle.http_host_header is None:
        return CheckResult(name, applicable=False, passed=True, severity="critical",
                            detail="SNI and/or HTTP Host header not observed in this flow.")

    host = _strip_port(bundle.http_host_header)
    passed = bundle.sni.strip().lower() == host.strip().lower()
    detail = f"TLS SNI={bundle.sni!r} vs HTTP Host={bundle.http_host_header!r}."
    return CheckResult(name, applicable=True, passed=passed, severity="critical", detail=detail)


# ---------------------------------------------------------------------------
# Check 3 -- Certificate Common Name vs SNI/Host
# ---------------------------------------------------------------------------

def _matches_common_name(common_name: str, target: str) -> bool:
    common_name = common_name.strip().lower()
    target = target.strip().lower()
    if common_name == target:
        return True
    if common_name.startswith("*."):
        suffix = common_name[1:]  # keep the leading dot: ".example.com"
        return target.endswith(suffix) and target.count(".") == suffix.count(".")
    return False


def check_certificate_cn_matches_requested_host(bundle: FlowFingerprint) -> CheckResult:
    """When a certificate is visible (TLS 1.2-or-earlier -- see
    x509_fingerprint.py's scope note), is it actually issued for the domain
    this flow is requesting? Prefers SNI (the earliest, most authoritative
    signal of intent) and falls back to the HTTP Host header if SNI wasn't
    captured.

    Matches against the Subject Alternative Name DNS names when the
    certificate has any -- that is what real clients check (RFC 6125
    section 6.4.4), and a certificate whose CN is "www.example.com" but
    whose SAN also lists "example.com" is perfectly valid for example.com.
    Falls back to the Subject Common Name only when there is no SAN.
    Supports a single leading wildcard ("*.example.com"), the only wildcard
    form that's actually valid in a real certificate.

    (The check name keeps its original "cn" wording so audit logs and
    reports stay comparable across versions.)
    """
    name = "certificate_cn_matches_requested_host"

    target = bundle.sni or bundle.http_host_header
    names = list(bundle.cert_san_dns_names or [])
    source = "SAN"
    if not names and bundle.cert_subject_common_name is not None:
        names = [bundle.cert_subject_common_name]
        source = "CN"
    if not names or target is None:
        return CheckResult(name, applicable=False, passed=True, severity="critical",
                            detail="No certificate names (SAN/CN) and/or no requested hostname (SNI/Host) observed in this flow.")

    target = _strip_port(target)
    passed = any(_matches_common_name(n, target) for n in names)
    shown = names[0] if len(names) == 1 else names
    detail = f"Certificate {source}={shown!r} vs requested host={target!r}."
    return CheckResult(name, applicable=True, passed=passed, severity="critical", detail=detail)


# ---------------------------------------------------------------------------
# Check 4 -- legacy TLS version vs a User-Agent claiming a modern browser
# ---------------------------------------------------------------------------

# Deliberately NOT a fingerprint database: this is one hardcoded, publicly
# documented fact (every mainstream browser vendor deprecated TLS 1.0/1.1 by
# 2020) applied as a logical rule, not a lookup against stored examples of
# what real browser traffic looks like.
_BROWSER_UA_TOKENS = ("mozilla", "chrome", "safari", "firefox", "edg/")


def _looks_like_browser(user_agent: str) -> bool:
    lowered = user_agent.lower()
    return any(token in lowered for token in _BROWSER_UA_TOKENS)


def check_tls_version_consistent_with_claimed_browser(bundle: FlowFingerprint) -> CheckResult:
    """If a flow's own User-Agent string claims to be a mainstream browser,
    but the SAME flow's TLS handshake negotiated a version every mainstream
    browser vendor dropped support for years ago, the flow's two
    self-reported layers contradict each other. The User-Agent is just a
    string the client chose to send -- it's compared here only against this
    flow's own negotiated TLS version, not against any external record of
    what that browser "should" look like.
    """
    name = "tls_version_consistent_with_claimed_browser"

    if bundle.user_agent is None:
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail="No User-Agent header observed in this flow.")

    claims_browser = _looks_like_browser(bundle.user_agent)
    if not claims_browser:
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail=f"User-Agent ({bundle.user_agent!r}) doesn't claim to be a mainstream browser; nothing to contradict.")

    passed = not bundle.is_legacy_tls
    detail = (
        f"User-Agent claims a mainstream browser ({bundle.user_agent!r}), "
        f"and this flow negotiated TLS version code {bundle.tls_version_code!r} "
        f"(legacy={bundle.is_legacy_tls})."
    )
    return CheckResult(name, applicable=True, passed=passed, severity="moderate", detail=detail)


# ---------------------------------------------------------------------------
# Check 5 -- certificate trustworthiness (supporting signal, not a hard
# contradiction by itself)
# ---------------------------------------------------------------------------

def check_certificate_is_trustworthy(bundle: FlowFingerprint) -> CheckResult:
    """Self-signed and/or expired certificates aren't proof of spoofing by
    themselves (internal tools and test environments use them legitimately)
    -- that's why this is "minor" severity, a supporting signal scoring.py
    weighs alongside everything else, never a deciding one on its own.
    """
    name = "certificate_is_trustworthy"

    if bundle.cert_is_self_signed is None:
        return CheckResult(name, applicable=False, passed=True, severity="minor",
                            detail="No certificate observed in this flow.")

    passed = not (bundle.cert_is_self_signed or bundle.cert_is_expired)
    detail = f"Certificate self-signed={bundle.cert_is_self_signed}, expired={bundle.cert_is_expired}."
    return CheckResult(name, applicable=True, passed=passed, severity="minor", detail=detail)


# A certificate whose notBefore is this close to the connection was issued
# for it, or minutes before it. Let's Encrypt backdates notBefore by 1 hour,
# so the window must be well above that to mean anything.
FRESH_CERTIFICATE_SECONDS = 24 * 3600


def check_certificate_was_not_freshly_issued(bundle: FlowFingerprint) -> CheckResult:
    """Validity dates prove nothing on their own -- anyone can mint a
    certificate valid for any window (self-signed for free, Let's Encrypt in
    seconds), so an attacker's certificate will always "be valid" at the
    moment we look. What the dates DO show is age: established sites present
    certificates days to months old; throwaway attack infrastructure
    (phishing, C2, an interception proxy minting per-host certificates)
    presents ones issued minutes ago. A notBefore AFTER the connection (not
    yet valid) fails too -- no correct server presents that.

    Minor and weak: a legitimate site is inside its first day after every
    renewal (~1/60 of the time for 60-day renewals). It's corroboration,
    never decisive. Only applies when the certificate was visible (TLS 1.2,
    or TLS 1.3 with a key log). This is NOT chain validation -- see
    docs/limitations.md.
    """
    name = "certificate_was_not_freshly_issued"
    if bundle.cert_age_seconds is None:
        return CheckResult(name, applicable=False, passed=True, severity="minor",
                            detail="No certificate observed in this flow.")
    age = bundle.cert_age_seconds
    passed = age >= FRESH_CERTIFICATE_SECONDS
    if age < 0:
        detail = f"Certificate was presented {-age / 3600:.1f} h before its notBefore -- not valid yet."
    else:
        detail = (f"Certificate was {age / 3600:.1f} h old at the connection "
                  f"(threshold {FRESH_CERTIFICATE_SECONDS // 3600} h).")
    return CheckResult(name, applicable=True, passed=passed, severity="minor", detail=detail,
                        evidence={"age_seconds": age, "threshold_seconds": FRESH_CERTIFICATE_SECONDS})


# A chain FAILURE is judged only when the capture is within this many days of
# the root list's date (the user's decision, 2026-11-10). The list is today's:
# a probe over FoxIO's 2022-2023 samples found most of them "failing" only
# because their roots (Baltimore CyberTrust, DigiCert Global Root CA) have
# since been retired. A chain that reaches a trusted root passes at any age.
ROOT_LIST_WINDOW_DAYS = 365

_CHAIN_FAILURE_WORDS = {
    "unknown_root": "Certificate chain ends at {end}, a self-signed certificate authority that is not a trusted root.",
    "incomplete": ("Certificate chain is incomplete: no certificate was sent for issuer {end}, "
                   "and it is not a trusted root."),
    "bad_signature": ("Certificate chain is broken: a certificate names {end} as its issuer, "
                      "but that issuer's key did not make its signature."),
    "expired_chain": ("Certificate chain reaches a trusted root only through {end}, "
                      "which was not valid at the time of the connection."),
}


def check_certificate_chains_to_trusted_root(bundle: FlowFingerprint) -> CheckResult:
    """Does the server's certificate chain, signature by signature, reach a
    root the public trusts? A TLS-intercepting proxy (mitmproxy, corporate
    inspection, antivirus HTTPS scanning) or a forger can mint a leaf with
    the right name and valid dates, and every leaf-only check passes it; what
    it cannot do is get that leaf signed by a public certificate authority.

    This check only READS the result stored on the flow record. The path
    search itself (real signature verification, never name matching) is
    fingerprinting/cert_chain.py, and the root list is
    fingerprinting/root_store.py (the `certifi` package): outside knowledge,
    like os_stack_table, entering in that one module. Because it reads stored
    fields only, the verdict can be reproduced from the database alone.

    Judged or not:
      - no result (no visible certificate list -- TLS 1.3 needs a key log --
        a self-signed leaf, a damaged list, no root store): not judged.
      - "unverifiable" (SHA-1 or explicit-parameter EC signatures the library
        cannot check): not judged. Never treated as a bad signature.
      - "trusted": passes, at any capture age.
      - any failure: fails ONLY within ROOT_LIST_WINDOW_DAYS of the root
        list's date. Further away, or when that date is unknown, the list
        cannot speak for the capture and the flow is not judged (the evidence
        says so).

    Moderate (the user's decision): alone it makes a session SUSPICIOUS,
    never FLAGGED. With the cross-flow mint check it reaches FLAGGED, which
    is two independent signs of interception.

    False alarms: a root retired from the list after the capture (inside the
    window); an honest server that forgets its intermediate ("incomplete" --
    browsers often paper over this, we cannot fetch anything); corporate TLS
    inspection (which IS interception, reported as such). Different certifi
    versions can disagree, hence the recorded version.
    Evasions: an interceptor whose CA is in the public list or who holds a
    mis-issued certificate; TLS 1.3 without a key log (nothing visible); a
    self-signed leaf (left to certificate_is_trustworthy, minor); SHA-1
    chains. No revocation, name constraints or certificate transparency.
    """
    name = "certificate_chains_to_trusted_root"
    status = bundle.cert_chain_status
    if status is None:
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail="No certificate chain result for this flow.")

    evidence: dict[str, Any] = {
        "status": status, "end": bundle.cert_chain_end, "certificates_sent": bundle.cert_chain_sent,
        "root_store_version": bundle.root_store_version, "root_store_date": bundle.root_store_date,
    }
    root_date = None
    if isinstance(bundle.root_store_date, str):
        try:
            root_date = datetime.date.fromisoformat(bundle.root_store_date)
        except ValueError:
            root_date = None
    days = None
    if root_date is not None:
        captured = bundle.captured_at
        if captured.tzinfo is None:
            captured = captured.replace(tzinfo=datetime.timezone.utc)
        days = (captured.astimezone(datetime.timezone.utc).date() - root_date).days
    evidence["days_from_root_list"] = days
    listing = f"root list certifi {bundle.root_store_version}"

    if status == "trusted":
        return CheckResult(name, applicable=True, passed=True, severity="moderate", evidence=evidence,
                            detail=f"Certificate chain verifies up to a trusted root ({listing}).")
    if status == "unverifiable":
        return CheckResult(name, applicable=False, passed=True, severity="moderate", evidence=evidence,
                            detail=f"Certificate chain uses a signature that cannot be verified here "
                                   f"(issuer {bundle.cert_chain_end}); not judged.")
    template = _CHAIN_FAILURE_WORDS.get(status)
    if template is None:
        return CheckResult(name, applicable=False, passed=True, severity="moderate", evidence=evidence,
                            detail=f"Unrecognised certificate chain status {status!r}; not judged.")
    finding = template.format(end=bundle.cert_chain_end)
    if days is None:
        evidence["root_list_date_unknown"] = True
        return CheckResult(name, applicable=False, passed=True, severity="moderate", evidence=evidence,
                            detail=f"{finding} The root list's date is unknown, so it cannot be said to "
                                   f"describe this capture's time: not judged.")
    if abs(days) > ROOT_LIST_WINDOW_DAYS:
        evidence["root_list_too_far"] = True
        return CheckResult(name, applicable=False, passed=True, severity="moderate", evidence=evidence,
                            detail=f"{finding} But the capture is {abs(days)} days from the root list's date "
                                   f"({bundle.root_store_date}), more than {ROOT_LIST_WINDOW_DAYS}: roots change "
                                   f"over time, so this is not judged.")
    return CheckResult(name, applicable=True, passed=False, severity="moderate", evidence=evidence,
                        detail=f"{finding} (Server sent {bundle.cert_chain_sent} certificate(s); {listing}.)")


# ---------------------------------------------------------------------------
# Visible-layer checks -- these need NO decryption, so they are what makes
# real encrypted HTTPS captures judgeable. Each one is still a rule about
# one flow agreeing with itself (or, for DNS, with the same client's own
# lookup in the same capture), never a comparison with stored examples.
# ---------------------------------------------------------------------------

_TLS13_CIPHERS = frozenset(range(0x1301, 0x1306))
_EXT_SUPPORTED_GROUPS = 0x000A
_EXT_SIGNATURE_ALGORITHMS = 0x000D
_EXT_PRE_SHARED_KEY = 0x0029
_EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
_EXT_KEY_SHARE = 0x0033
_EXT_RENEGOTIATION_INFO = 0xFF01
_SCSV_RENEGOTIATION = 0x00FF
_TLS13 = 0x0304


def check_server_choice_within_client_offer(bundle: FlowFingerprint) -> CheckResult:
    """A TLS server may only pick from what the client offered: one of its
    cipher suites, one of its versions, one of its ALPN protocols, and only
    extensions the client sent first (RFC 8446 sections 4.1.3 and 4.2;
    RFC 5246 section 7.4.1.4). The chosen cipher must also fit the chosen
    version (TLS 1.3 suites only with TLS 1.3).

    A ServerHello that breaks this didn't come from a server answering THIS
    ClientHello -- the signature of a relay/MITM answering a different
    handshake than the one on the wire, or of a forged handshake. Visible
    on every captured TLS connection, no decryption needed.
    """
    name = "server_choice_within_client_offer"
    if bundle.client_cipher_suites is None or bundle.server_cipher_suite is None:
        return CheckResult(name, applicable=False, passed=True, severity="critical",
                            detail="ClientHello and/or ServerHello not captured for this flow.")

    offered_ciphers = set(bundle.client_cipher_suites)
    offered_exts = set(bundle.client_extension_types or [])
    offered_versions = {v for v in (bundle.client_supported_versions or []) if not is_grease(v)}
    violations: list[str] = []

    cipher = bundle.server_cipher_suite
    if cipher not in offered_ciphers:
        violations.append(f"server chose cipher 0x{cipher:04x}, which the client never offered")

    version = bundle.server_selected_version
    if version is not None:
        if offered_versions and version not in offered_versions:
            violations.append(f"server chose version 0x{version:04x}, not in the client's supported_versions")
        if not offered_versions and version == _TLS13:
            violations.append("server chose TLS 1.3 although the client sent no supported_versions extension")
        if version == _TLS13 and cipher not in _TLS13_CIPHERS:
            violations.append(f"TLS 1.3 negotiated with non-TLS-1.3 cipher 0x{cipher:04x}")
        if version != _TLS13 and cipher in _TLS13_CIPHERS:
            violations.append(f"TLS-1.3-only cipher 0x{cipher:04x} with version 0x{version:04x}")

    for ext in bundle.server_extension_types or []:
        if ext in offered_exts:
            continue
        if ext == _EXT_RENEGOTIATION_INFO and _SCSV_RENEGOTIATION in offered_ciphers:
            continue  # RFC 5746: the SCSV cipher stands in for the extension
        violations.append(f"server sent extension 0x{ext:04x} the client didn't offer")

    if bundle.alpn_selected and bundle.alpn_offered and bundle.alpn_selected not in bundle.alpn_offered:
        violations.append(f"server selected ALPN {bundle.alpn_selected!r}, not in the client's offer {bundle.alpn_offered}")

    detail = ("Server's ServerHello choices are all within the client's offer."
              if not violations else "Server choice outside the client's offer: " + "; ".join(violations) + ".")
    return CheckResult(name, applicable=True, passed=not violations, severity="critical", detail=detail,
                        evidence={"violations": violations, "server_cipher": f"0x{cipher:04x}",
                                  "server_version": None if version is None else f"0x{version:04x}",
                                  "alpn_selected": bundle.alpn_selected, "alpn_offered": bundle.alpn_offered})


def check_tls13_offer_is_coherent(bundle: FlowFingerprint) -> CheckResult:
    """A ClientHello that offers TLS 1.3 must carry what TLS 1.3 needs to
    actually complete (RFC 8446 sections 4.1.1, 4.2 and 9.2): at least one
    TLS 1.3 cipher suite, and either a key_share + supported_groups pair or
    a PSK-only resumption (pre_shared_key + psk_key_exchange_modes), plus
    signature_algorithms when certificates are used. The reverse also
    holds: offering only TLS 1.3 cipher suites without advertising TLS 1.3
    is a hello that can never succeed.

    Real TLS stacks emit coherent hellos because they actually intend to
    finish the handshake. Hand-assembled or mutated hellos -- e.g. a tool
    pasting a browser's version list onto its own cipher list -- often
    don't. Applies to TCP and QUIC ClientHellos alike.
    """
    name = "tls13_offer_is_coherent"
    if bundle.client_cipher_suites is None or bundle.client_extension_types is None:
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail="No ClientHello captured for this flow.")

    exts = set(bundle.client_extension_types)
    ciphers = {c for c in bundle.client_cipher_suites if not is_grease(c)}
    offers_13 = _TLS13 in set(bundle.client_supported_versions or [])
    only_13_ciphers = bool(ciphers) and ciphers <= _TLS13_CIPHERS
    if not offers_13 and not only_13_ciphers:
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail="Client does not offer TLS 1.3; nothing to check.")

    psk_only = _EXT_PRE_SHARED_KEY in exts and _EXT_PSK_KEY_EXCHANGE_MODES in exts
    violations: list[str] = []
    if offers_13:
        if not ciphers & _TLS13_CIPHERS:
            violations.append("offers TLS 1.3 but no TLS 1.3 cipher suite")
        if _EXT_KEY_SHARE not in exts and not psk_only:
            violations.append("offers TLS 1.3 but sends neither key_share nor a PSK-only resumption")
        if _EXT_KEY_SHARE in exts and _EXT_SUPPORTED_GROUPS not in exts:
            violations.append("sends key_share without supported_groups")
        if _EXT_SIGNATURE_ALGORITHMS not in exts and not psk_only:
            violations.append("offers TLS 1.3 certificate authentication without signature_algorithms")
    elif only_13_ciphers:
        violations.append("offers only TLS 1.3 cipher suites but does not advertise TLS 1.3 in supported_versions")

    detail = ("ClientHello's TLS 1.3 offer is internally complete."
              if not violations else "Incoherent TLS 1.3 offer: " + "; ".join(violations) + ".")
    return CheckResult(name, applicable=True, passed=not violations, severity="moderate", detail=detail,
                        evidence={"violations": violations})


def check_grease_usage_is_consistent(bundle: FlowFingerprint) -> CheckResult:
    """GREASE (RFC 8701) is a stack-wide behavior: a TLS library that
    GREASEs does so in its cipher list AND its extension list in the same
    hello (Chrome, Edge, Safari, BoringSSL-based clients). GREASE in one of
    them but not the other means the hello was assembled from pieces --
    the typical artifact of a client copying part of a browser's hello.
    Clients that don't GREASE at all (Firefox, curl, OpenSSL) make this
    check inapplicable, not passing or failing. Minor severity: a supporting
    signal, never decisive on its own.
    """
    name = "grease_usage_is_consistent"
    lists = {
        "cipher_suites": bundle.client_cipher_suites or [],
        "extensions": bundle.client_extension_types or [],
        "supported_groups": bundle.client_supported_groups or [],
        "supported_versions": bundle.client_supported_versions or [],
    }
    where = {key: any(is_grease(v) for v in values) for key, values in lists.items()}
    if bundle.client_cipher_suites is None or not any(where.values()):
        return CheckResult(name, applicable=False, passed=True, severity="minor",
                            detail="No GREASE values in this ClientHello (or no ClientHello); nothing to compare.")
    passed = where["cipher_suites"] and where["extensions"]
    present = [key for key, flag in where.items() if flag]
    detail = (f"GREASE present in {', '.join(present)}" +
              ("." if passed else " -- but not in both the cipher list and the extension list."))
    return CheckResult(name, applicable=True, passed=passed, severity="minor", detail=detail,
                        evidence={"grease_in": present})


# A route change mid-connection can shift a path by a hop or two; packets
# claiming to come from the same client but differing by more than this
# came from different places.
TTL_TOLERANCE_HOPS = 2

# The starting TTL / hop limit common operating systems put on packets they
# send: 64 (Linux, macOS, Android, iOS), 128 (Windows), 255 (some network
# gear, Solaris). A packet still carrying one of these crossed zero routers.
COMMON_INITIAL_TTLS = frozenset({64, 128, 255})


def check_client_ttl_is_stable(bundle: FlowFingerprint) -> CheckResult:
    """Every packet one host sends on one connection starts with the same
    initial TTL and crosses the same path, so it arrives with the same TTL
    (give or take a route change). Packets in one flow claiming to be the
    client but arriving with clearly different TTLs were not all sent by
    the same machine -- injected packets, or a relay taking over part of
    the connection.

    Zero-hop captures are inapplicable: when every client packet carries the
    same unmodified initial TTL (64/128/255), no router sat between the
    client and the capture point. That happens when capturing ON the client
    (its own outgoing TTL never changes) or on its first-hop router. In both
    cases an injector on the same network segment would arrive with the
    same untouched TTL, so a "pass" would prove nothing. Mixed initial
    values (e.g. [64, 128]) are still judged -- two different OS stacks
    sending as one client is exactly what this check is for.
    """
    name = "client_ttl_is_stable"
    ttls = bundle.originator_ttls or []
    if not ttls or bundle.originator_packet_count < 2:
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail="Fewer than two client packets with a TTL in this flow.")
    if len(set(ttls)) == 1 and ttls[0] in COMMON_INITIAL_TTLS:
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail=(f"Every client packet carried the unmodified initial TTL {ttls[0]} (zero "
                                    "router hops): the capture was taken on the client or its first-hop "
                                    "router, where TTL stability proves nothing."),
                            evidence={"ttls": ttls, "zero_hop": True})
    spread = max(ttls) - min(ttls)
    passed = spread <= TTL_TOLERANCE_HOPS
    detail = (f"Client packets arrived with TTL values {ttls} (spread {spread} hops, "
              f"tolerance {TTL_TOLERANCE_HOPS}).")
    return CheckResult(name, applicable=True, passed=passed, severity="moderate", detail=detail,
                        evidence={"ttls": ttls, "spread": spread, "tolerance": TTL_TOLERANCE_HOPS})


def check_sni_destination_matches_dns(bundle: FlowFingerprint) -> CheckResult:
    """If this client looked up the SNI's name in the same capture (before
    connecting, and the answer's DNS TTL was still running), the address it
    then connected to should be one of the answers. Connecting elsewhere
    while naming that site in the SNI is the domain-fronting / SNI-spoofing
    pattern -- seen entirely from plaintext DNS and the plaintext ClientHello.

    Cached answers don't count against the client: the destination passes
    when any of THIS client's lookups in the capture (any time) returned it
    for that name, and expired answers leave the check inapplicable (see
    dns_correlation.py -- other clients' answers are excluded so a forged
    reply to another host can't launder a fronted connection). Moderate, not critical: a DoH-using browser can
    still legitimately get a different CDN edge than the OS's plain lookup.

    Only answers of the destination's address family count (A for an IPv4
    connection, AAAA for IPv6). Found on a real Chromium capture: the host's
    resolver had the A answer cached, so only the AAAA lookup reached the
    wire, and the IPv4 connection "failed" against IPv6 answers. No
    same-family answer = no evidence = inapplicable. Not a new evasion: a
    client that keeps its A lookup off the wire could equally use DoH.
    """
    name = "sni_destination_matches_dns"
    if not bundle.sni or not bundle.dns_answers_for_sni or not bundle.dst_ip:
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail="No fresh DNS answer for this flow's SNI seen from this client before the connection.")
    family = _ip_version(bundle.dst_ip)
    own = [ip for ip in bundle.dns_answers_for_sni if _ip_version(ip) == family]
    elsewhere = [ip for ip in (bundle.dns_addresses_for_name or []) if _ip_version(ip) == family]
    if family is None or not own:
        kind = f"IPv{family}" if family else "same-family"
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail=f"The connection is {kind} but the DNS answers seen for {bundle.sni!r} are all of "
                                   f"the other address family ({bundle.dns_answers_for_sni}); they can't show which "
                                   f"{kind} address the name has (that answer likely came from a local cache).",
                            evidence={"sni": bundle.sni, "dst_ip": bundle.dst_ip,
                                      "other_family_answers": bundle.dns_answers_for_sni})
    in_own = bundle.dst_ip in own
    in_capture = bundle.dst_ip in elsewhere
    passed = in_own or in_capture
    detail = f"Client resolved {bundle.sni!r} to {own} and connected to {bundle.dst_ip}"
    if not in_own and in_capture:
        detail += " -- a different answer, but another of this client's lookups tied that address to the name (cached answer)"
    detail += "."
    return CheckResult(name, applicable=True, passed=passed, severity="moderate", detail=detail,
                        evidence={"sni": bundle.sni, "dns_answers": own, "dst_ip": bundle.dst_ip,
                                  "client_addresses_for_name": elsewhere})


def _ip_version(address: str):
    try:
        return ipaddress.ip_address(address).version
    except ValueError:
        return None


def check_client_os_consistent_across_layers(bundle: FlowFingerprint) -> CheckResult:
    """The client's operating system shows on several layers of one flow:
    its kernel writes the TCP SYN options and the initial TTL, its
    User-Agent names a platform, and some TLS stacks exist on one OS only
    (Safari's). An impersonator copies the layers it controls -- a perfect
    browser ClientHello, a browser User-Agent -- but its own kernel still
    writes TCP. curl-impersonate on Linux sending "Chrome on Windows" is
    exactly this: Linux TCP, Windows User-Agent.

    THE ONE CHECK THAT USES OUTSIDE KNOWLEDGE: os_stack_table.py, a short
    sourced table of which OS produces which trait (see its docstring for
    why that is not a fingerprint database). It only translates each layer
    into an OS family; the comparison is still between this flow's own
    layers. Unknown traits make the check inapplicable, never failed.
    Moderate: Tor Browser / Firefox resistFingerprinting report "Windows"
    on every OS, and a TCP-terminating proxy replaces the client's TCP.
    """
    name = "client_os_consistent_across_layers"
    tcp_families, tcp_basis = tcp_os_family(bundle.ja4t, bundle.originator_ttls)
    claims = []   # (layer, what it claims, OS family)
    ua_family = user_agent_os_family(bundle.user_agent)
    if ua_family:
        claims.append(("http", f"User-Agent platform {ua_family}", ua_family))
    stack = tls_stack_os_family(bundle.ja4)
    if stack:
        claims.append(("tls", f"{stack[1]} TLS hello ({stack[0]}-only)", stack[0]))
    if tcp_families is None or not claims:
        why = tcp_basis if tcp_families is None else "no layer claims an OS (no platform in a User-Agent, no single-OS TLS stack)"
        return CheckResult(name, applicable=False, passed=True, severity="moderate",
                            detail=f"Can't compare OS across layers: {why}.",
                            evidence={"tcp_basis": tcp_basis})
    tcp_text = "/".join(sorted(tcp_families))
    mismatches = [what for _layer, what, family in claims if family not in tcp_families]
    detail = (f"TCP/IP stack is {tcp_text} ({tcp_basis}); " + "; ".join(what for _l, what, _f in claims) +
              (". All agree." if not mismatches else " -- contradicts the TCP/IP stack."))
    return CheckResult(name, applicable=True, passed=not mismatches, severity="moderate", detail=detail,
                        evidence={"tcp_os": sorted(tcp_families), "tcp_basis": tcp_basis,
                                  "claims": [{"layer": l, "claim": w, "os": f} for l, w, f in claims],
                                  "mismatches": mismatches})


def check_tcp_options_match_ttl(bundle: FlowFingerprint) -> CheckResult:
    """The client's kernel writes both the TCP SYN option layout and the
    initial IP TTL, so the two name the same OS family (os_stack_table.py).
    A Linux option layout arriving with a Windows-sized TTL (or the reverse)
    means someone changed one half -- typically a Linux box raising its TTL
    to 128 to pass as Windows -- or that two machines' packets are mixed.

    Minor: a home router that rewrites TTLs (a common trick to hide phone
    tethering, e.g. TTL 65) produces the same mismatch legitimately. As with
    the OS check, an unknown layout, no TTL, or a 255 start is inapplicable.
    """
    name = "tcp_options_match_ttl"
    found = tcp_options_vs_ttl(bundle.ja4t, bundle.originator_ttls)
    if found is None:
        return CheckResult(name, applicable=False, passed=True, severity="minor",
                            detail="No TCP SYN option layout and TTL that the OS table both knows.")
    family, start, band = found
    passed = family in band
    band_text = "/".join(sorted(band))
    detail = (f"SYN option layout is {family}'s; client TTLs {bundle.originator_ttls} started at {start} "
              f"({band_text})" + ("." if passed else " -- the same kernel can't have written both."))
    return CheckResult(name, applicable=True, passed=passed, severity="minor", detail=detail,
                        evidence={"layout_os": family, "initial_ttl": start, "ttl_os": sorted(band),
                                  "ttls": bundle.originator_ttls})


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

ALL_CHECKS = (
    check_alpn_matches_observed_http_version,
    check_sni_matches_host_header,
    check_certificate_cn_matches_requested_host,
    check_tls_version_consistent_with_claimed_browser,
    check_certificate_is_trustworthy,
    check_server_choice_within_client_offer,
    check_tls13_offer_is_coherent,
    check_grease_usage_is_consistent,
    check_client_ttl_is_stable,
    check_sni_destination_matches_dns,
    check_client_os_consistent_across_layers,
    check_tcp_options_match_ttl,
    check_certificate_was_not_freshly_issued,
    check_certificate_chains_to_trusted_root,
)

# Layers each check compares. Names match the per-layer weight keys in
# changeling/config/config.yaml (<layer>_weight).
CHECK_LAYERS: dict[str, tuple[str, ...]] = {
    "alpn_matches_observed_http_version": ("tls", "http"),
    "sni_matches_host_header": ("tls", "http"),
    "certificate_cn_matches_requested_host": ("certificate", "tls"),
    "tls_version_consistent_with_claimed_browser": ("tls", "http"),
    "certificate_is_trustworthy": ("certificate",),
    "server_choice_within_client_offer": ("tls", "server_tls"),
    "tls13_offer_is_coherent": ("tls",),
    "grease_usage_is_consistent": ("tls",),
    "client_ttl_is_stable": ("tcp",),
    "sni_destination_matches_dns": ("tls", "dns"),
    "client_os_consistent_across_layers": ("tcp", "tls", "http"),
    "tcp_options_match_ttl": ("tcp",),
    "certificate_was_not_freshly_issued": ("certificate",),
    "certificate_chains_to_trusted_root": ("certificate",),
}


def run_all_checks(bundle: FlowFingerprint) -> list[CheckResult]:
    """Runs every registered check against one flow's bundle and tags each
    result with the layers it compared. Each check is independent and
    side-effect-free -- no shared state or ordering dependency."""
    return [replace(result, layers=CHECK_LAYERS.get(result.check_name, ())) for result in
            (check(bundle) for check in ALL_CHECKS)]