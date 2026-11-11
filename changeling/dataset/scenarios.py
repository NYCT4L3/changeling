"""
Week 8 -- labeled synthetic dataset.

Each LabeledScenario is a small set of FlowFingerprints plus the ground truth a
human decided BEFORE running the detector: what kind of client it represents
(category) and what verdict the detector should reach.

Honest scope: these are hand-built, deterministic scenarios that exercise every
consistency rule and the session/drift logic -- they measure whether the LOGIC
behaves as designed, not how it performs on real-world traffic. Real captures
(Week 11) are the complement. Fingerprint strings are placeholders except JA4T,
and the Safari JA4,
which are FoxIO-published values (see detection/os_stack_table.py).

Categories: "benign" (coherent client), "spoofed" (impersonation signal),
"anomalous" (odd but not impersonation, e.g. self-signed cert), "unknown"
(too little data to judge). Core path: never imports changeling.reference.
"""

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from changeling.models.flow_fingerprint import FlowFingerprint

T0 = datetime(2026, 1, 1, 12, 0, 0)
JA4T_WIN = "64240_2-1-3-1-1-4_1460_8"
JA4T_LINUX = "29200_2-4-8-1-3_1460_7"  # Linux option layout (FoxIO), older-kernel window
JA4T_MAC = "65535_2-1-3-1-1-8-4-0-0_1460_6"  # FoxIO-published Mac OSX/iPhone
SAFARI_JA4 = "t13d2014h2_a09f3c656075_14788d8d241b"  # FoxIO-published Safari
SAFARI_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
             "(KHTML, like Gecko) Version/17.0 Safari/605.1.15")
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36"
FIREFOX_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"


@dataclass(frozen=True)
class LabeledScenario:
    scenario_id: str
    description: str
    category: str            # benign | spoofed | anomalous | unknown
    expected_verdict: str    # applies to every session the scenario produces
    expected_session_count: int
    bundles: tuple


_H2 = dict(alpn_selected="h2", http_version_family="http2", ja4h=None)


def _b(flow_id, offset=0, **kw):
    base = dict(
        flow_id=flow_id, protocol="tcp", captured_at=T0 + timedelta(seconds=offset),
        src_ip="198.51.100.10", dst_ip="203.0.113.80", ja4t=JA4T_WIN, ja4="t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb",
        sni="example.com", http_host_header="example.com", alpn_offered=["h2", "http/1.1"],
        alpn_selected="http/1.1", http_version_family="http1", user_agent=CHROME_UA,
        ja4h="ge11cn020000_cccccccccccc", is_legacy_tls=False,
    )
    base.update(kw)
    return FlowFingerprint(**base)


# What a passive observer sees of a modern browser's HTTPS connection: the
# full ClientHello and ServerHello, TTLs, but no HTTP layer (it's encrypted).
GREASE = 0x0A0A
_CHROME_HELLO = dict(
    client_cipher_suites=[GREASE, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030],
    client_extension_types=[GREASE, 0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0023, 0x0010, 0x0005, 0x000D,
                            0x0012, 0x0033, 0x002D, 0x002B, 0x001B, GREASE],
    client_supported_versions=[GREASE, 0x0304, 0x0303],
    client_supported_groups=[GREASE, 0x11EC, 0x001D, 0x0017],
    client_signature_algorithms=[0x0403, 0x0804, 0x0401],
)
_TLS13_SERVER = dict(server_cipher_suite=0x1301, server_selected_version=0x0304, server_extension_types=[0x002B, 0x0033])


def _encrypted(flow_id, offset=0, **kw):
    """A TLS 1.3 browser flow seen WITHOUT a key log: no HTTP layer at all."""
    base = dict(sni="example.com", alpn_offered=["h2", "http/1.1"], alpn_selected=None, http_version_family="unknown",
                http_host_header=None, user_agent=None, ja4h=None, ja4="t13d1516h2_8daaf6152771_02713d6af862",
                originator_ttls=[121], originator_packet_count=12, **_CHROME_HELLO, **_TLS13_SERVER)
    base.update(kw)
    return _b(flow_id, offset, **base)


def _good_cert(**kw):
    return dict(cert_subject_common_name="example.com", cert_is_self_signed=False, cert_is_expired=False, **kw)


# Certificate chain result as the bundle would carry it (cert_chain.py). The
# root list's date sits a month before the scenarios' capture time, so a
# chain failure is inside the one-year window and is judged.
_ROOT_LIST = dict(root_store_version="2025.12.02", root_store_date="2025-12-02")


def build_scenarios() -> list[LabeledScenario]:
    S = LabeledScenario
    return [
        S("benign_chrome_http1", "Chrome-like client, HTTP/1.1, everything agrees", "benign", "CONSISTENT", 1,
          (_b("a1"), _b("a2", 5))),
        S("benign_firefox_h2_cert", "Firefox-like client over h2 with a valid matching certificate", "benign", "CONSISTENT", 1,
          (_b("b1", ja4t=JA4T_LINUX, user_agent=FIREFOX_UA, alpn_selected="h2", http_version_family="http2",
              ja4h=None, ja4h2="h2s_dddddddddddd", http_host_header=None, **_good_cert()),)),
        S("benign_honest_curl", "curl that says it is curl; no browser claim to contradict", "benign", "CONSISTENT", 1,
          (_b("c1", user_agent="curl/8.4.0", ja4="t13d3112h1_eeeeeeeeeeee_ffffffffffff"),)),
        S("benign_shared_nat", "Two different devices behind one public IP stay separate sessions", "benign", "CONSISTENT", 2,
          (_b("d1"), _b("d2", 3, ja4t=JA4T_LINUX, user_agent=FIREFOX_UA, ja4="t13d1717h2_aaaaaaaaaaaa_123456789012"))),
        S("spoof_sni_host_mismatch", "TLS SNI says one site, HTTP Host says another", "spoofed", "FLAGGED", 1,
          (_b("e1", http_host_header="other.example"),)),
        S("spoof_alpn_http_mismatch", "ALPN negotiated h2 but the client spoke HTTP/1.1", "spoofed", "FLAGGED", 1,
          (_b("f1", alpn_selected="h2", http_version_family="http1"),)),
        S("spoof_cert_cn_mismatch", "Server certificate is for a different host than requested", "spoofed", "FLAGGED", 1,
          (_b("g1", cert_subject_common_name="unrelated.example", cert_is_self_signed=False, cert_is_expired=False),)),
        S("spoof_legacy_tls_browser_ua", "Claims modern Chrome but negotiated legacy TLS", "spoofed", "SUSPICIOUS", 1,
          (_b("h1", is_legacy_tls=True),)),
        S("spoof_ua_drift", "Same TCP+TLS client changes User-Agent mid-session", "spoofed", "SUSPICIOUS", 1,
          (_b("i1"), _b("i2", 10, user_agent="curl/8.4.0"))),
        S("spoof_ua_and_ja4h2_drift", "Same client changes User-Agent and HTTP/2 settings", "spoofed", "FLAGGED", 1,
          (_b("j1", **_H2, ja4h2="h2_04_5daf3f1ccea5"),
           _b("j2", 10, **_H2, user_agent="curl/8.4.0", ja4h2="h2_03_b3d448b88ab0"))),
        S("anomalous_self_signed_cert", "Self-signed certificate; unusual but not impersonation", "anomalous", "SUSPICIOUS", 1,
          (_b("k1", cert_subject_common_name="example.com", cert_is_self_signed=True, cert_is_expired=False),)),
        S("unknown_thin_flow", "Almost nothing observable, so no confident verdict", "unknown", "UNCERTAIN", 1,
          (_b("l1", sni=None, http_host_header=None, alpn_selected=None, alpn_offered=[],
              http_version_family="unknown", user_agent=None, ja4h=None),)),
        # --- encrypted traffic, no key log: only the visible-layer checks can apply ---
        S("benign_encrypted_chrome", "Encrypted Chrome-like session: coherent hello, valid server choice, stable TTL, "
          "connects where its DNS pointed", "benign", "CONSISTENT", 1,
          (_encrypted("m1", dns_answers_for_sni=["203.0.113.80"]), _encrypted("m2", 4))),
        S("spoof_relay_server_choice", "Server picked a cipher the client never offered: answers a different "
          "handshake (relay/MITM)", "spoofed", "FLAGGED", 1,
          (_encrypted("n1", server_cipher_suite=0x009C, server_selected_version=0x0303, server_extension_types=[]),)),
        S("spoof_assembled_hello", "Hello advertises TLS 1.3 without a key share and GREASEs only its cipher "
          "list; the server's key_share answer then can't match it either", "spoofed", "FLAGGED", 1,
          (_encrypted("o1", client_extension_types=[0x0000, 0x0010, 0x000D, 0x002B]),)),
        S("spoof_sni_dns_mismatch", "Client resolved the SNI's name to one address, then connected to another "
          "(domain-fronting pattern)", "spoofed", "SUSPICIOUS", 1,
          (_encrypted("p1", dns_answers_for_sni=["192.0.2.55"]),)),
        # --- OS-vs-stack table (os_stack_table.py): a coherent browser hello from the wrong kernel ---
        S("spoof_impersonator_linux_claims_windows", "curl-impersonate style: perfect Chrome-on-Windows TLS and "
          "User-Agent, but the TCP SYN and TTL are a Linux kernel's", "spoofed", "SUSPICIOUS", 1,
          (_b("q1", ja4t=JA4T_LINUX, originator_ttls=[52], originator_packet_count=9),)),
        S("spoof_safari_hello_from_linux", "Encrypted, no key log: a Safari ClientHello (Apple-only TLS stack) "
          "sent by a Linux TCP stack", "spoofed", "SUSPICIOUS", 1,
          (_encrypted("r1", ja4t=JA4T_LINUX, ja4=SAFARI_JA4, originator_ttls=[55]),)),
        S("benign_safari_on_mac", "Safari on macOS: Apple TLS stack, Apple TCP stack, Macintosh User-Agent",
          "benign", "CONSISTENT", 1,
          (_b("s1", ja4t=JA4T_MAC, ja4=SAFARI_JA4, user_agent=SAFARI_UA, originator_ttls=[58],
              originator_packet_count=10),)),
        S("spoof_interception_unknown_root", "TLS interception: right name, valid dates, but the chain ends at a "
          "private certificate authority no public root vouches for", "spoofed", "SUSPICIOUS", 1,
          (_b("u1", cert_chain_status="unknown_root", cert_chain_end="CN=Inspection Proxy CA,O=Example Corp",
              cert_chain_sent=2, cert_age_seconds=3 * 86400.0, **_ROOT_LIST, **_good_cert()),)),
        S("benign_trusted_chain", "Ordinary site: the certificate chain verifies up to a public trusted root",
          "benign", "CONSISTENT", 1,
          (_b("v1", cert_chain_status="trusted", cert_chain_sent=3, cert_age_seconds=30 * 86400.0,
              **_ROOT_LIST, **_good_cert()),)),
    ]


def write_dataset(path: Path, scenarios=None) -> int:
    """One JSON line per scenario with its bundles and ground truth; returns line count."""
    scenarios = scenarios or build_scenarios()
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for s in scenarios:
            handle.write(json.dumps({
                "scenario_id": s.scenario_id, "description": s.description, "category": s.category,
                "expected_verdict": s.expected_verdict, "expected_session_count": s.expected_session_count,
                "bundles": [b.to_dict() for b in s.bundles],
            }, sort_keys=True, default=str) + "\n")
    return len(scenarios)