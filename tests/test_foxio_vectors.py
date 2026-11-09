"""
Our JA4 / JA4S / JA4T / JA4H / JA4X against FoxIO's REFERENCE outputs.

tests/data/foxio_ja4/ holds a subset of FoxIO's sample pcaps plus the values
their reference implementation (rust/ja4 snapshot tests) produces for each
stream -- the official test vectors. Each pcap goes through our normal
pipeline (load_pcap -> create_flows -> build_flow_fingerprint) and every
expected value must match, except for the cases listed in KNOWN_DIFFERENCES,
each with its reason. A new mismatch fails the test; so does a "known"
difference that has started matching (so the list can't go stale).

For JA4 on QUIC, FoxIO's "ja4" field holds what we call ja4q (the "q..."
string). For JA4H and JA4X, FoxIO lists every request / certificate in the
stream; we fingerprint the first request and the leaf certificate, so the
check is "ours is one of theirs".
"""

import json
from functools import lru_cache
from pathlib import Path

import pytest

from crosslayer.capture.flow_manager import create_flows
from crosslayer.capture.traffic_capture import load_pcap
from crosslayer.fingerprinting.bundle import build_flow_fingerprint
from crosslayer.fingerprinting.tls_decrypt import resolve_keylog

DATA = Path(__file__).parent / "data" / "foxio_ja4"
EXPECTED = json.loads((DATA / "expected.json").read_text())

# (pcap, stream, field) -> why we differ on purpose / can't produce it yet.
KNOWN_DIFFERENCES = {
    ("tls-non-ascii-alpn.pcapng", 0, "ja4"): (
        "FoxIO's written spec (technical_details/JA4.md) says a non-alphanumeric ALPN "
        "(here 0xBA 0xAD) is printed as the first+last hex characters -> 'bd'; their rust "
        "implementation prints '99'. We follow the written spec."),
}


@lru_cache(maxsize=None)
def _bundles(pcap: str) -> dict:
    """Bundles keyed by 4-tuple (both orientations). Decrypts with the
    secrets embedded in a pcapng (as FoxIO does) or, for the trimmed pcap
    we cut from a larger FoxIO capture, the `<pcap>.keys.log` sidecar --
    that's how HTTP/2 JA4H and TLS 1.3 JA4X get compared at all."""
    path = DATA / "pcap" / pcap
    sidecar = path.with_name(path.name + ".keys.log")
    keylog, _embedded = resolve_keylog(path, sidecar if sidecar.exists() else None)
    by_endpoints = {}
    for flow in create_flows(load_pcap(str(path))).values():
        bundle = build_flow_fingerprint(flow, keylog)
        by_endpoints[(flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port)] = bundle
        by_endpoints[(flow.dst_ip, flow.src_ip, flow.dst_port, flow.src_port)] = bundle
    return by_endpoints


def _ours(bundle, field: str, expected):
    if field == "ja4":
        return bundle.ja4q if str(expected).startswith("q") else bundle.ja4
    return getattr(bundle, field)


def _matches(ours, expected) -> bool:
    return ours in expected if isinstance(expected, list) else ours == expected


PCAPS = sorted({case["pcap"] for case in EXPECTED["cases"]})


@pytest.mark.parametrize("pcap", PCAPS)
def test_matches_foxio_reference_outputs(pcap):
    unexpected, fixed = [], []
    for case in (c for c in EXPECTED["cases"] if c["pcap"] == pcap):
        key = (pcap, case["stream"], case["field"])
        bundle = _bundles(pcap).get((case["src"], case["dst"], case["src_port"], case["dst_port"]))
        ours = _ours(bundle, case["field"], case["expected"]) if bundle is not None else "<no flow>"
        ok = _matches(ours, case["expected"])
        if ok and key in KNOWN_DIFFERENCES:
            fixed.append(key)
        elif not ok and key not in KNOWN_DIFFERENCES:
            unexpected.append(f"stream {case['stream']} {case['field']}: expected {case['expected']}, got {ours}")
    assert not unexpected, "\n".join(unexpected)
    assert not fixed, f"now matching, remove from KNOWN_DIFFERENCES: {fixed}"


def test_vectors_cover_every_fingerprint_type():
    counts = {}
    for case in EXPECTED["cases"]:
        counts[case["field"]] = counts.get(case["field"], 0) + 1
    assert set(counts) == {"ja4", "ja4s", "ja4t", "ja4h", "ja4x"}
    assert sum(counts.values()) > 300
