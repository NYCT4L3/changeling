"""Labeled real-capture evaluation (changeling/evaluation/real_captures.py)."""

import ast
import datetime
from dataclasses import replace
from pathlib import Path

import pytest

from changeling import cli
from changeling.dataset.scenarios import build_scenarios
from changeling.evaluation.real_captures import (LabelsError, LoadedCapture, evaluate_captures, flow_in_scope,
                                          load_labels)
from changeling.models.flow_fingerprint import FlowFingerprint

FOXIO = Path(__file__).parent / "data" / "foxio_ja4" / "pcap"
SCENARIOS = {s.scenario_id: s for s in build_scenarios()}


def _write(tmp_path, body: str) -> Path:
    path = tmp_path / "labels.yaml"
    path.write_text(body)
    return path


def _bundles(scenario_id, **changes):
    return [replace(b, **changes) for b in SCENARIOS[scenario_id].bundles]


def _touch(tmp_path, *names):
    for name in names:
        (tmp_path / name).write_bytes(b"")


# --- labels file ---------------------------------------------------------------

def test_labels_load_with_paths_relative_to_the_labels_file(tmp_path):
    labels = load_labels(_write(tmp_path, """
captures:
  - name: safari-on-linux
    pcap: a.pcap
    keylog: a.keys.log
    scope: targets
    category: spoofed
    expect: SUSPICIOUS
    targets: Example.COM.
    note: curl-impersonate
"""))
    assert len(labels) == 1
    label = labels[0]
    assert label.pcap == tmp_path / "a.pcap" and label.keylog == tmp_path / "a.keys.log"
    assert label.targets == ["example.com"] and label.expect == "SUSPICIOUS" and label.scope == "targets"


@pytest.mark.parametrize("entry, message", [
    ("name: x\n    pcap: a.pcap\n    category: evil\n    targets: ['*']", "category"),
    ("name: x\n    pcap: a.pcap\n    category: benign\n    expect: FINE\n    targets: ['*']", "expect"),
    ("name: x\n    pcap: a.pcap\n    category: benign", "targets"),
    ("name: x\n    category: benign\n    targets: ['*']", "pcap"),
    ("name: x\n    pcap: a.pcap\n    category: benign\n    scope: keylog", "needs a 'keylog'"),
    ("name: x\n    pcap: a.pcap\n    category: benign\n    scope: vibes\n    targets: ['*']", "scope"),
    ("pcap: a.pcap\n    category: benign\n    targets: ['*']", "name"),
])
def test_malformed_entries_are_rejected_with_a_reason(tmp_path, entry, message):
    with pytest.raises(LabelsError, match=message):
        load_labels(_write(tmp_path, f"captures:\n  - {entry}\n"))


def test_duplicate_names_are_rejected(tmp_path):
    entry = "  - name: x\n    pcap: a.pcap\n    category: benign\n    targets: ['*']\n"
    with pytest.raises(LabelsError, match="duplicate"):
        load_labels(_write(tmp_path, "captures:\n" + entry + entry))


# --- scope -----------------------------------------------------------------------

def _fp(**kw):
    return FlowFingerprint(flow_id="f", protocol="tcp", captured_at=datetime.datetime(2026, 1, 1), **kw)


def test_scope_matches_the_target_and_its_subdomains_only():
    targets = ["example.com"]
    assert flow_in_scope(_fp(sni="example.com"), targets)
    assert flow_in_scope(_fp(sni="www.example.com"), targets)
    assert flow_in_scope(_fp(sni=None, http_host_header="example.com:8443"), targets)
    assert not flow_in_scope(_fp(sni="evilexample.com"), targets)       # suffix without a dot boundary
    assert not flow_in_scope(_fp(sni=None), targets)                     # unattributable
    assert flow_in_scope(_fp(sni=None), ["*"])


# --- evaluation -------------------------------------------------------------------

def test_background_traffic_is_out_of_scope_not_a_false_negative(tmp_path):
    _touch(tmp_path, "s.pcap")
    labels = load_labels(_write(tmp_path, """
captures:
  - name: safari-on-linux
    pcap: s.pcap
    category: spoofed
    expect: SUSPICIOUS
    targets: [example.com]
"""))
    background = _bundles("benign_chrome_http1", sni="update.vendor.example", http_host_header="update.vendor.example",
                          src_ip="10.9.9.9")
    attack = _bundles("spoof_safari_hello_from_linux")
    report, outcomes = evaluate_captures(labels, loader=lambda label: LoadedCapture(background + attack))
    assert report.tp == 1 and report.fn == 0 and not report.verdict_mismatches
    assert outcomes[0].out_of_scope_sessions == 1 and [v for _, v in outcomes[0].verdicts] == ["SUSPICIOUS"]


def test_categories_and_expected_verdicts_use_the_shared_policy(tmp_path):
    _touch(tmp_path, "b.pcap", "s.pcap", "a.pcap")
    labels = load_labels(_write(tmp_path, """
captures:
  - {name: browse, pcap: b.pcap, category: benign, targets: ["*"]}
  - {name: fronting, pcap: s.pcap, category: spoofed, expect: SUSPICIOUS, targets: [example.com]}
  - {name: mitm, pcap: a.pcap, category: anomalous, targets: [example.com]}
"""))
    data = {"browse": _bundles("benign_chrome_http1"), "fronting": _bundles("spoof_sni_host_mismatch"),
            "mitm": _bundles("anomalous_self_signed_cert")}
    report, _ = evaluate_captures(labels, loader=lambda label: LoadedCapture(data[label.name]))
    assert (report.tn, report.tp, report.fp, report.fn) == (1, 1, 0, 0)
    assert report.anomalous_total == 1 and report.anomalous_alerted == 1
    assert report.verdict_mismatches == [("fronting", "SUSPICIOUS", "FLAGGED")]
    strict, _ = evaluate_captures(labels, strict=True, loader=lambda label: LoadedCapture(data[label.name]))
    assert strict.tp == 1 and strict.anomalous_alerted == 0               # SUSPICIOUS isn't a strict alert


def test_missing_files_are_reported_not_skipped_silently(tmp_path):
    labels = load_labels(_write(tmp_path, "captures:\n  - {name: gone, pcap: gone.pcap, category: benign, targets: ['*']}\n"))
    report, outcomes = evaluate_captures(labels, loader=lambda label: pytest.fail("must not load"))
    assert "not found" in outcomes[0].error and report.tn == 0


def test_real_capture_end_to_end_with_embedded_keys(tmp_path):
    pcap = FOXIO / "chrome-cloudflare-quic-with-secrets.pcapng"
    labels = load_labels(_write(tmp_path, f"""
captures:
  - name: chrome-to-cloudflare
    pcap: {pcap}
    category: benign
    expect: CONSISTENT
    targets: ["*"]
"""))
    report, outcomes = evaluate_captures(labels)
    assert outcomes[0].error is None and outcomes[0].decrypted_flows == 2
    assert report.tn == 2 and report.fp == 0 and not report.verdict_mismatches


def test_cli_evaluate_captures(tmp_path, capsys):
    pcap = FOXIO / "chrome-cloudflare-quic-with-secrets.pcapng"
    path = _write(tmp_path, f"captures:\n  - {{name: c, pcap: {pcap}, category: benign, targets: ['*']}}\n")
    assert cli.main(["evaluate-captures", str(path)]) == 0
    out = capsys.readouterr().out
    assert "[benign] c: CONSISTENT, CONSISTENT" in out and "TN=2" in out
    assert cli.main(["evaluate-captures", str(tmp_path / "missing.yaml")]) == 2
    bad = _write(tmp_path, "captures: nope\n")
    assert cli.main(["evaluate-captures", str(bad)]) == 2


def test_keylog_is_the_default_scope_and_needs_no_targets(tmp_path):
    labels = load_labels(_write(tmp_path, "captures:\n  - {name: x, pcap: a.pcap, keylog: a.keys.log, category: benign}\n"))
    assert labels[0].scope == "keylog" and labels[0].targets == []


def test_keylog_scope_ignores_a_background_client_that_hit_a_target(tmp_path):
    # Regression (first real capture, 2026-11-04): a background Chrome opened github.com -- a target --
    # during a Safari-impersonation run; hostname scope counted it as a missed spoof.
    _touch(tmp_path, "s.pcap", "s.keys.log")
    labels = load_labels(_write(tmp_path, """
captures:
  - {name: safari, pcap: s.pcap, keylog: s.keys.log, category: spoofed, expect: SUSPICIOUS, targets: [github.com]}
"""))
    attack = _bundles("spoof_safari_hello_from_linux", sni="github.com", http_host_header="github.com")
    background = _bundles("benign_encrypted_chrome", sni="github.com", src_ip="10.9.9.9")
    loaded = LoadedCapture(attack + background, {b.flow_id for b in attack})
    report, outcomes = evaluate_captures(labels, loader=lambda label: loaded)
    assert (report.tp, report.fn) == (1, 0) and not report.verdict_mismatches
    assert outcomes[0].out_of_scope_sessions == 1 and outcomes[0].owned_flows == len(attack)
    targets_scope = [replace(labels[0], scope="targets")]
    report, _ = evaluate_captures(targets_scope, loader=lambda label: loaded)
    assert report.fn == 1                                      # what hostname scope got wrong


def test_ownership_comes_from_client_randoms_in_the_labels_own_keylog(tmp_path):
    from tests.tls_sessions import make_tls_session

    from scapy.utils import wrpcap

    session = make_tls_session(tmp_path, version="1.3", alpn=("h2",))
    pcap = tmp_path / "session.pcap"
    wrpcap(str(pcap), session.packets)
    other = tmp_path / "someone-else.keys.log"
    other.write_text("CLIENT_RANDOM " + "00" * 32 + " " + "11" * 48 + "\n")
    for keylog, owned in ((session.keylog_path, 1), (other, 0)):
        labels = load_labels(_write(tmp_path, f"captures:\n  - {{name: s, pcap: {pcap}, "
                                              f"keylog: {keylog}, category: benign}}\n"))
        _, outcomes = evaluate_captures(labels)
        assert outcomes[0].owned_flows == owned
        assert len(outcomes[0].verdicts) == owned               # nothing owned -> nothing scored


def test_labels_never_reach_the_detector():
    source = Path("changeling/evaluation/real_captures.py").read_text()
    imported = {n.module for n in ast.walk(ast.parse(source)) if isinstance(n, ast.ImportFrom)}
    assert not any(m.startswith(("changeling.reference", "changeling.storage", "changeling.explanation")) for m in imported)
