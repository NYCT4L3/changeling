"""Session-level check: leaf certificates minted at connection time
(changeling/detection/session_checks.py). The numbers mirror two real captures:
the mitmproxy one (4 leaves, ages within 0.48 s, notBefores 2.0 s apart) and
Chrome's batch-issued Google certificates (notBefores 1 s apart, opened at the
same instant), which must NOT fire."""

import ast
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from changeling.detection.audit_log import append_result
from changeling.detection.session_checks import (
    MINTED_MIN_CERTIFICATES,
    check_certificates_not_minted_on_the_fly,
)
from changeling.detection.session_scoring import analyze_session
from changeling.models.flow_fingerprint import FlowFingerprint
from changeling.models.session import Session
from changeling.reporting.explanation import WHY_IT_MATTERS, explain_session

T0 = datetime(2026, 11, 4, 16, 23, 32, tzinfo=timezone.utc)
MITM = "O=mitmproxy,CN=mitmproxy"
TWO_DAYS_MINUS_5H = 43 * 3600.0


def _leaf(n, sni, *, at, age, issuer=MITM, sha=None):
    return FlowFingerprint(
        flow_id=f"f{n}", protocol="tcp", captured_at=at, src_ip="10.0.0.2", dst_ip="127.0.0.1",
        sni=sni, cert_subject_common_name=sni, cert_san_dns_names=[sni],
        cert_is_self_signed=False, cert_is_expired=False,
        cert_issuer=issuer, cert_sha256=sha or f"{n:064x}", cert_age_seconds=age,
    )


def _session(*flows):
    return Session("s1", "10.0.0.2", "ja4t", "ja4", list(flows))


def _mitm_session():
    # (connect offset, age jitter) taken from the real capture
    timing = [(0.00, -0.18), (0.48, 0.30), (1.34, 0.16), (2.10, -0.08)]
    hosts = ["example.com", "www.wikipedia.org", "github.com", "www.cloudflare.com"]
    return _session(*(
        _leaf(i, host, at=T0 + timedelta(seconds=dt), age=TWO_DAYS_MINUS_5H + jitter)
        for i, (host, (dt, jitter)) in enumerate(zip(hosts, timing))
    ))


def test_minted_leaves_fail():
    result = check_certificates_not_minted_on_the_fly(_mitm_session())
    assert result.applicable and not result.passed
    assert result.severity == "moderate" and result.layers == ("certificate",)
    assert result.evidence["issuer"] == MITM
    assert sorted(result.evidence["flow_ids"]) == ["f0", "f1", "f2", "f3"]
    assert result.evidence["age_spread_seconds"] <= 1.0
    assert result.evidence["not_before_spread_seconds"] >= 1.5
    assert "minted at connection time" in result.detail


def test_batch_issued_leaves_opened_together_pass():
    # Google Trust Services: notBefores within 1 s, all opened at one instant,
    # so the ages match too. Same notBefore spread as age spread -> a batch.
    base = 2375670.0
    session = _session(
        _leaf(0, "www.google.com", at=T0, age=base + 1.0, issuer="CN=WE2"),
        _leaf(1, "accounts.google.com", at=T0, age=base, issuer="CN=WE2"),
        _leaf(2, "update.googleapis.com", at=T0, age=base + 0.6, issuer="CN=WE2"),
    )
    result = check_certificates_not_minted_on_the_fly(session)
    assert result.applicable and result.passed


def test_unrelated_ages_from_one_issuer_pass():
    session = _session(*(
        _leaf(i, f"site{i}.example", at=T0 + timedelta(seconds=i), age=age, issuer="CN=R10")
        for i, age in enumerate([258398.9, 2169424.7, 3709672.7, 630273.8])
    ))
    result = check_certificates_not_minted_on_the_fly(session)
    assert result.applicable and result.passed
    assert result.evidence["leaves_per_issuer"] == {"CN=R10": 4}


def test_same_leaf_seen_many_times_counts_once():
    # One multi-SAN certificate presented on 4 connections spread over time:
    # its age grows with the connection time, and it's ONE leaf anyway.
    session = _session(*(
        _leaf(i, f"n{i}.example", at=T0 + timedelta(seconds=3 * i), age=1000.0 + 3 * i, sha="aa" * 32)
        for i in range(4)
    ))
    assert not check_certificates_not_minted_on_the_fly(session).applicable


def test_fewer_than_min_leaves_per_issuer_is_inapplicable():
    flows = [_leaf(i, f"h{i}", at=T0 + timedelta(seconds=2 * i), age=500.0, issuer=f"CN=CA{i % 2}")
             for i in range(2 * (MINTED_MIN_CERTIFICATES - 1))]
    assert not check_certificates_not_minted_on_the_fly(_session(*flows)).applicable
    assert not check_certificates_not_minted_on_the_fly(_session()).applicable


def test_equal_ages_only_after_spreading_connections_out():
    # Equal ages but everything opened within 1.5 s and issued together:
    # can't tell minting from a batch, so it passes (documented evasion).
    session = _session(*(
        _leaf(i, f"h{i}", at=T0 + timedelta(seconds=0.4 * i), age=5000.0 + 0.4 * i)
        for i in range(4)
    ))
    assert check_certificates_not_minted_on_the_fly(session).passed


def test_session_verdict_explanation_and_audit(tmp_path):
    result = analyze_session(_mitm_session())
    assert result.verdict == "SUSPICIOUS"
    assert "certificates_not_minted_on_the_fly" in result.score.failed_checks
    assert result.score.contributions["certificates_not_minted_on_the_fly"] == 20
    assert [c.check_name for c in result.session_checks] == ["certificates_not_minted_on_the_fly"]

    reasons = explain_session(result).reasons
    assert [r.source for r in reasons] == ["certificates_not_minted_on_the_fly"]
    assert reasons[0].flow_id == "f0"
    assert "certificates_not_minted_on_the_fly" in WHY_IT_MATTERS

    log = tmp_path / "a.jsonl"
    append_result(log, result)
    body = json.loads(log.read_text().splitlines()[0])
    assert body["session_checks"][0]["check"] == "certificates_not_minted_on_the_fly"
    assert body["session_checks"][0]["passed"] is False


def test_clean_session_has_inapplicable_session_check_and_unchanged_score():
    result = analyze_session(_session(_leaf(0, "a", at=T0, age=9e6)))
    assert result.verdict == "CONSISTENT"
    assert not result.session_checks[0].applicable
    # an inapplicable session check adds nothing to the flow's own count
    assert result.score.applicable_count == result.flow_judgements[0].score.applicable_count


def test_results_db_stores_session_check(tmp_path):
    from changeling.storage.results_db import ResultsDB

    session = _mitm_session()
    result = analyze_session(session)
    db = ResultsDB(tmp_path / "r.sqlite")
    db.record_run(session.flows, [result], source="test")
    row = db.conn.execute("SELECT * FROM checks WHERE flow_id = ?", ("session:s1",)).fetchone()
    assert row["check_name"] == "certificates_not_minted_on_the_fly"
    assert row["passed"] == 0 and row["points"] == 20


def test_bundle_records_issuer_and_leaf_hash():
    from changeling.fingerprinting.bundle import _apply_certificate

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf.example")])
    issuer = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "mitmproxy"),
                        x509.NameAttribute(NameOID.COMMON_NAME, "mitmproxy")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
            .serial_number(1).not_valid_before(T0 - timedelta(days=2)).not_valid_after(T0 + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    bundle = FlowFingerprint(flow_id="x", protocol="tcp", captured_at=T0)
    _apply_certificate(bundle, cert)
    assert bundle.cert_issuer == "CN=mitmproxy,O=mitmproxy"
    assert bundle.cert_sha256 == cert.fingerprint(hashes.SHA256()).hex()
    assert bundle.cert_age_seconds == 2 * 86400


def test_module_imports_nothing_outside_the_core():
    tree = ast.parse(Path("changeling/detection/session_checks.py").read_text())
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    for forbidden in ("changeling.reference", "changeling.storage", "changeling.explanation"):
        assert not any(m and m.startswith(forbidden) for m in imported), forbidden
