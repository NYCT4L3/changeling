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


# ---------------------------------------------------------------------------
# end to end: real handshakes and a real capture
# ---------------------------------------------------------------------------

def _session_bundle(tmp_path, version, with_keylog=True):
    """A genuine OpenSSL handshake whose server certificate comes from a
    private CA, judged against a root list dated the day of the capture that
    does not contain that CA."""
    from changeling.capture.flow_manager import create_flows
    from changeling.fingerprinting.bundle import build_flow_fingerprint
    from changeling.fingerprinting.cert_chain import RootStore
    from changeling.fingerprinting.tls_decrypt import load_keylog
    from tests.chain_fixtures import make_hierarchy
    from tests.tls_sessions import make_tls_session

    session = make_tls_session(tmp_path, version=version, ca_signed=True)
    flow = next(iter(create_flows(session.packets).values()))
    day = flow.first_seen.date()
    roots = RootStore.from_certificates([make_hierarchy().root], version=day.strftime("%Y.%m.%d"), date=day)
    return build_flow_fingerprint(flow, load_keylog(session.keylog_path) if with_keylog else None, roots=roots)


@pytest.mark.parametrize("version", ["1.2", "1.3"])
def test_real_session_behind_a_private_ca_fails_on_its_own(tmp_path, version):
    """What interception looks like on the wire (genuine OpenSSL client and
    server): right name, valid dates, a leaf issued by a CA no root list
    knows, and only the leaf sent. One flow, and it alerts."""
    bundle = _session_bundle(tmp_path, version)
    assert (bundle.cert_chain_status, bundle.cert_chain_sent) == ("incomplete", 1)
    assert bundle.cert_chain_end == "CN=Throwaway Interception CA"
    by_name = {r.check_name: r for r in run_all_checks(bundle)}
    chain = by_name["certificate_chains_to_trusted_root"]
    assert (chain.applicable, chain.passed) == (True, False)
    assert "Throwaway Interception CA" in chain.detail
    assert by_name["certificate_is_trustworthy"].passed is True          # not self-signed: the old checks miss it
    assert by_name["certificate_cn_matches_requested_host"].passed is True


def test_tls13_chain_needs_a_key_log(tmp_path):
    bundle = _session_bundle(tmp_path, "1.3", with_keylog=False)
    assert bundle.cert_chain_status is None
    assert check_certificate_chains_to_trusted_root(bundle).applicable is False


def test_old_real_capture_is_not_judged():
    """FoxIO's 2022 Chrome -> Cloudflare capture: its chain ended at a root
    that has since been retired, so against today's list the path search
    fails -- and the check must NOT judge it (more than a year from the
    list). Both sessions stay CONSISTENT. Uses the real root list, so it is
    skipped without certifi; a list that still trusts the chain passes too."""
    pytest.importorskip("certifi")
    pytest.importorskip("brotli")
    from pathlib import Path

    from changeling.capture.flow_manager import create_flows
    from changeling.capture.traffic_capture import load_pcap
    from changeling.fingerprinting.bundle import build_flow_fingerprints
    from changeling.fingerprinting.tls_decrypt import resolve_keylog
    from changeling.pipeline import run_pipeline

    pcap = Path(__file__).parent / "data" / "foxio_ja4" / "pcap" / "chrome-cloudflare-quic-with-secrets.pcapng"
    keylog, _embedded = resolve_keylog(pcap)
    bundles = build_flow_fingerprints(create_flows(load_pcap(str(pcap))).values(), keylog)
    assert len(bundles) == 2
    for bundle in bundles:
        assert bundle.cert_chain_status is not None and bundle.cert_chain_sent >= 2
        result = check_certificate_chains_to_trusted_root(bundle)
        if bundle.cert_chain_status != "trusted":
            assert result.applicable is False and result.evidence["root_list_too_far"] is True
    out = run_pipeline(bundles)
    assert [r.verdict for r in out.results] == ["CONSISTENT", "CONSISTENT"]
