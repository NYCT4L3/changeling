"""certificate_chains_to_trusted_root: reads the stored chain result only,
and judges a FAILURE only when the root list can speak for the capture
(within a year of the list's date)."""

import datetime

import pytest

from changeling.detection.consistency import (
    ROOT_LIST_WINDOW_DAYS,
    check_certificate_chains_to_trusted_root,
    run_all_checks,
)
from changeling.detection.scoring import compute_score, determine_verdict
from changeling.models.flow_fingerprint import FlowFingerprint

LIST_DATE = datetime.date(2026, 7, 22)
UTC = datetime.timezone.utc
FAILURES = ["unknown_root", "incomplete", "bad_signature", "expired_chain"]


def _bundle(status, captured_at=datetime.datetime(2026, 11, 1, 12, 0, tzinfo=UTC), **overrides) -> FlowFingerprint:
    fields = dict(
        flow_id="f1", protocol="tcp", captured_at=captured_at, src_ip="10.0.0.5", dst_ip="93.184.216.34",
        cert_chain_status=status, cert_chain_sent=1,
        cert_chain_end=None if status in (None, "trusted") else "CN=mitmproxy,O=mitmproxy",
        root_store_version="2026.07.22", root_store_date=LIST_DATE.isoformat(),
    )
    fields.update(overrides)
    return FlowFingerprint(**fields)


def _at(days: int) -> datetime.datetime:
    return datetime.datetime.combine(LIST_DATE, datetime.time(12, 0), tzinfo=UTC) + datetime.timedelta(days=days)


@pytest.mark.parametrize("status", [None, "unverifiable", "something_new"])
def test_not_judged(status):
    result = check_certificate_chains_to_trusted_root(_bundle(status))
    assert result.applicable is False and result.passed is True
    assert result.severity == "moderate"


def test_trusted_passes_at_any_age():
    for captured in (datetime.datetime(2013, 5, 1, tzinfo=UTC), _at(0), datetime.datetime(2040, 1, 1, tzinfo=UTC)):
        result = check_certificate_chains_to_trusted_root(_bundle("trusted", captured))
        assert result.applicable is True and result.passed is True
    no_date = check_certificate_chains_to_trusted_root(_bundle("trusted", root_store_date=None))
    assert no_date.applicable is True and no_date.passed is True


@pytest.mark.parametrize("status", FAILURES)
def test_failure_inside_the_window_fails(status):
    result = check_certificate_chains_to_trusted_root(_bundle(status))
    assert result.applicable is True and result.passed is False
    assert result.severity == "moderate"
    by_name = {r.check_name: r for r in run_all_checks(_bundle(status))}
    assert by_name["certificate_chains_to_trusted_root"].layers == ("certificate",)


@pytest.mark.parametrize("status", FAILURES)
def test_window_edge(status):
    """Review focus 4: 365 days either side is judged, 366 is not."""
    assert ROOT_LIST_WINDOW_DAYS == 365
    for days in (365, -365, 0):
        result = check_certificate_chains_to_trusted_root(_bundle(status, _at(days)))
        assert (result.applicable, result.passed) == (True, False), days
    for days in (366, -366, 4000, -4000):
        result = check_certificate_chains_to_trusted_root(_bundle(status, _at(days)))
        assert (result.applicable, result.passed) == (False, True), days


@pytest.mark.parametrize("date", [None, "", "not-a-date", "2026.07.22", 20260722])
def test_unknown_root_list_date_is_not_judged(date):
    result = check_certificate_chains_to_trusted_root(_bundle("unknown_root", root_store_date=date))
    assert result.applicable is False and result.passed is True
    assert result.evidence["root_list_date_unknown"] is True


def test_naive_capture_time():
    """A naive captured_at is UTC; it must not raise against the list's date."""
    inside = check_certificate_chains_to_trusted_root(_bundle("incomplete", datetime.datetime(2026, 11, 1, 12, 0)))
    assert (inside.applicable, inside.passed) == (True, False)
    outside = check_certificate_chains_to_trusted_root(_bundle("incomplete", datetime.datetime(2022, 11, 1, 12, 0)))
    assert outside.applicable is False


def test_capture_time_in_another_zone_is_compared_in_utc():
    plus14 = datetime.timezone(datetime.timedelta(hours=14))
    late = datetime.datetime.combine(LIST_DATE + datetime.timedelta(days=366), datetime.time(1, 0), tzinfo=plus14)
    assert check_certificate_chains_to_trusted_root(_bundle("incomplete", late)).applicable is True   # still day 365 in UTC


def test_detail_and_evidence():
    result = check_certificate_chains_to_trusted_root(_bundle("incomplete"))
    assert "incomplete" in result.detail and "CN=mitmproxy,O=mitmproxy" in result.detail
    assert result.evidence == {
        "status": "incomplete", "end": "CN=mitmproxy,O=mitmproxy", "certificates_sent": 1,
        "root_store_version": "2026.07.22", "root_store_date": "2026-07-22", "days_from_root_list": 102,
    }
    words = {"unknown_root": "not a trusted root", "bad_signature": "signature", "expired_chain": "not valid at"}
    for status, phrase in words.items():
        detail = check_certificate_chains_to_trusted_root(_bundle(status)).detail
        assert phrase in detail and "CN=mitmproxy,O=mitmproxy" in detail, detail
    trusted = check_certificate_chains_to_trusted_root(_bundle("trusted", cert_chain_sent=3))
    assert "trusted root" in trusted.detail and "2026.07.22" in trusted.detail
    assert trusted.evidence["status"] == "trusted" and trusted.evidence["certificates_sent"] == 3


def test_out_of_window_evidence_says_why():
    result = check_certificate_chains_to_trusted_root(_bundle("unknown_root", datetime.datetime(2022, 11, 1, tzinfo=UTC)))
    assert result.applicable is False
    assert result.evidence["root_list_too_far"] is True and result.evidence["status"] == "unknown_root"
    assert result.evidence["days_from_root_list"] < -365
    assert "2026-07-22" in result.detail and "not judged" in result.detail


def test_single_failure_is_suspicious_not_flagged():
    """The user's decision: an unknown root alone is SUSPICIOUS (20 points),
    never FLAGGED on its own."""
    bundle = _bundle("incomplete", sni="example.com", cert_subject_common_name="example.com",
                     cert_san_dns_names=["example.com"], cert_is_self_signed=False, cert_is_expired=False,
                     cert_age_seconds=40 * 86400.0)
    score = compute_score(run_all_checks(bundle))
    assert score.score == 20
    assert determine_verdict(score) == "SUSPICIOUS"


def test_the_check_reads_only_the_stored_fields():
    """detection/* stays free of the root store and the path builder: the
    verdict is reproducible from the stored flow record alone."""
    from changeling.detection import consistency
    from tests import import_scan

    imported = import_scan.imported_modules(consistency.__file__)
    assert not [m for m in imported if "root_store" in m or "cert_chain" in m or m.startswith("certifi")]
