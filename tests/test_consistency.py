"""
Unit tests for consistency.py's individual checks. These construct
FlowFingerprint records directly (no packets, no scapy) since each check
only ever looks at bundle fields -- that's the whole point of having built
the bundle layer in Week 4 first.
"""

import datetime

from changeling.detection.consistency import (
    check_alpn_matches_observed_http_version,
    check_certificate_cn_matches_requested_host,
    check_certificate_is_trustworthy,
    check_sni_matches_host_header,
    check_tls_version_consistent_with_claimed_browser,
    run_all_checks,
)
from changeling.models.flow_fingerprint import FlowFingerprint


def _bundle(**overrides) -> FlowFingerprint:
    defaults = dict(
        flow_id="test-flow",
        protocol="tcp",
        captured_at=datetime.datetime.now(),
    )
    defaults.update(overrides)
    return FlowFingerprint(**defaults)


# ---------------------------------------------------------------------------
# check_alpn_matches_observed_http_version
# ---------------------------------------------------------------------------

def test_alpn_check_not_applicable_when_no_alpn_selected():
    result = check_alpn_matches_observed_http_version(_bundle(http_version_family="http1"))
    assert result.applicable is False


def test_alpn_check_not_applicable_for_http3():
    result = check_alpn_matches_observed_http_version(_bundle(alpn_selected="h2", http_version_family="http3"))
    assert result.applicable is False


def test_alpn_check_not_applicable_for_unrecognized_alpn_value():
    result = check_alpn_matches_observed_http_version(_bundle(alpn_selected="spdy/3", http_version_family="http1"))
    assert result.applicable is False


def test_alpn_check_passes_when_h2_matches_http2_traffic():
    result = check_alpn_matches_observed_http_version(_bundle(alpn_selected="h2", http_version_family="http2"))
    assert result.applicable is True
    assert result.passed is True


def test_alpn_check_fails_when_h2_negotiated_but_http1_observed():
    result = check_alpn_matches_observed_http_version(_bundle(alpn_selected="h2", http_version_family="http1"))
    assert result.applicable is True
    assert result.passed is False
    assert result.severity == "critical"


def test_alpn_check_passes_for_http1_1():
    result = check_alpn_matches_observed_http_version(_bundle(alpn_selected="http/1.1", http_version_family="http1"))
    assert result.passed is True


# ---------------------------------------------------------------------------
# check_sni_matches_host_header
# ---------------------------------------------------------------------------

def test_sni_host_check_not_applicable_when_either_missing():
    assert check_sni_matches_host_header(_bundle(sni="example.com")).applicable is False
    assert check_sni_matches_host_header(_bundle(http_host_header="example.com")).applicable is False


def test_sni_host_check_passes_on_exact_match():
    result = check_sni_matches_host_header(_bundle(sni="example.com", http_host_header="example.com"))
    assert result.applicable is True
    assert result.passed is True


def test_sni_host_check_ignores_port_in_host_header():
    result = check_sni_matches_host_header(_bundle(sni="example.com", http_host_header="example.com:8443"))
    assert result.passed is True


def test_sni_host_check_fails_on_mismatch():
    result = check_sni_matches_host_header(_bundle(sni="bank-real.example", http_host_header="evil-phish.example"))
    assert result.applicable is True
    assert result.passed is False
    assert result.severity == "critical"


# ---------------------------------------------------------------------------
# check_certificate_cn_matches_requested_host
# ---------------------------------------------------------------------------

def test_cn_check_not_applicable_when_no_cert_or_no_target():
    assert check_certificate_cn_matches_requested_host(_bundle(sni="example.com")).applicable is False
    assert check_certificate_cn_matches_requested_host(_bundle(cert_subject_common_name="example.com")).applicable is False


def test_cn_check_passes_on_exact_match_preferring_sni():
    result = check_certificate_cn_matches_requested_host(
        _bundle(cert_subject_common_name="example.com", sni="example.com", http_host_header="other.example")
    )
    assert result.passed is True


def test_cn_check_supports_single_level_wildcard():
    result = check_certificate_cn_matches_requested_host(
        _bundle(cert_subject_common_name="*.example.com", sni="sub.example.com")
    )
    assert result.passed is True


def test_cn_check_wildcard_does_not_match_multiple_subdomain_levels():
    result = check_certificate_cn_matches_requested_host(
        _bundle(cert_subject_common_name="*.example.com", sni="a.b.example.com")
    )
    assert result.passed is False


def test_cn_check_falls_back_to_host_header_when_no_sni():
    result = check_certificate_cn_matches_requested_host(
        _bundle(cert_subject_common_name="example.com", http_host_header="example.com")
    )
    assert result.applicable is True
    assert result.passed is True


def test_cn_check_fails_on_mismatch():
    result = check_certificate_cn_matches_requested_host(
        _bundle(cert_subject_common_name="real-bank.example", sni="evil-phish.example")
    )
    assert result.passed is False


# ---------------------------------------------------------------------------
# check_tls_version_consistent_with_claimed_browser
# ---------------------------------------------------------------------------

def test_browser_tls_check_not_applicable_without_user_agent():
    assert check_tls_version_consistent_with_claimed_browser(_bundle()).applicable is False


def test_browser_tls_check_not_applicable_for_non_browser_ua():
    result = check_tls_version_consistent_with_claimed_browser(
        _bundle(user_agent="python-requests/2.31", is_legacy_tls=True)
    )
    assert result.applicable is False


def test_browser_tls_check_passes_for_modern_tls_and_browser_ua():
    result = check_tls_version_consistent_with_claimed_browser(
        _bundle(user_agent="Mozilla/5.0 Chrome/120.0", is_legacy_tls=False)
    )
    assert result.applicable is True
    assert result.passed is True


def test_browser_tls_check_fails_for_legacy_tls_and_browser_ua():
    result = check_tls_version_consistent_with_claimed_browser(
        _bundle(user_agent="Mozilla/5.0 Chrome/120.0", is_legacy_tls=True)
    )
    assert result.applicable is True
    assert result.passed is False
    assert result.severity == "moderate"


# ---------------------------------------------------------------------------
# check_certificate_is_trustworthy
# ---------------------------------------------------------------------------

def test_cert_trust_check_not_applicable_without_certificate():
    assert check_certificate_is_trustworthy(_bundle()).applicable is False


def test_cert_trust_check_passes_for_valid_cert():
    result = check_certificate_is_trustworthy(_bundle(cert_is_self_signed=False, cert_is_expired=False))
    assert result.passed is True


def test_cert_trust_check_fails_for_self_signed():
    result = check_certificate_is_trustworthy(_bundle(cert_is_self_signed=True, cert_is_expired=False))
    assert result.passed is False
    assert result.severity == "minor"


def test_cert_trust_check_fails_for_expired():
    result = check_certificate_is_trustworthy(_bundle(cert_is_self_signed=False, cert_is_expired=True))
    assert result.passed is False


# ---------------------------------------------------------------------------
# run_all_checks
# ---------------------------------------------------------------------------

def test_run_all_checks_returns_one_result_per_registered_check():
    results = run_all_checks(_bundle())
    names = {r.check_name for r in results}
    assert names == {
        "alpn_matches_observed_http_version",
        "sni_matches_host_header",
        "certificate_cn_matches_requested_host",
        "tls_version_consistent_with_claimed_browser",
        "certificate_is_trustworthy",
        "server_choice_within_client_offer",
        "tls13_offer_is_coherent",
        "grease_usage_is_consistent",
        "client_ttl_is_stable",
        "sni_destination_matches_dns",
        "client_os_consistent_across_layers",
        "tcp_options_match_ttl",
        "certificate_was_not_freshly_issued",
        "certificate_chains_to_trusted_root",
    }
    assert all(r.layers for r in results)   # every check says which layers it compared

def test_certificate_check_matches_san_even_when_cn_differs():
    from changeling.detection.consistency import check_certificate_cn_matches_requested_host
    result = check_certificate_cn_matches_requested_host(
        _bundle(sni="example.com", cert_subject_common_name="www.example.com",
                cert_san_dns_names=["www.example.com", "example.com"]))
    assert result.applicable and result.passed


def test_certificate_check_fails_when_no_san_entry_matches():
    from changeling.detection.consistency import check_certificate_cn_matches_requested_host
    result = check_certificate_cn_matches_requested_host(
        _bundle(sni="example.com", cert_subject_common_name="example.com", cert_san_dns_names=["other.example"]))
    assert result.applicable and not result.passed
