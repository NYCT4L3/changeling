"""
The OS-vs-stack table (detection/os_stack_table.py) and the check built on it
(consistency.check_client_os_consistent_across_layers).

The table's TCP and Safari values are FoxIO-published (ja4plus-mapping.csv);
these tests pin them, check that anything unknown makes the check
inapplicable rather than failed, and run the check over real captures where
genuine browsers on Windows and macOS must pass.
"""

import ast
import datetime
from pathlib import Path

from crosslayer.capture.flow_manager import create_flows
from crosslayer.capture.traffic_capture import load_pcap
from crosslayer.detection.consistency import check_client_os_consistent_across_layers as check
from crosslayer.detection.os_stack_table import (
    APPLE,
    LINUX,
    WINDOWS,
    initial_ttl,
    tcp_os_family,
    tls_stack_os_family,
    user_agent_os_family,
)
from crosslayer.fingerprinting.bundle import build_flow_fingerprints
from crosslayer.fingerprinting.tls_decrypt import resolve_keylog
from crosslayer.models.flow_fingerprint import FlowFingerprint
from tests.test_foxio_vectors import DATA

JA4T_WINDOWS = "64240_2-1-3-1-1-4_1460_8"          # FoxIO: Windows 10
JA4T_LINUX = "64240_2-4-8-1-3_1460_7"              # FoxIO: WSL Ubuntu 22.04
JA4T_MAC = "65535_2-1-3-1-1-8-4-0-0_1460_6"        # FoxIO: Mac OSX/iPhone
SAFARI_JA4 = "t13d2014h2_a09f3c656075_14788d8d241b"
CHROME_JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
CHROME_WINDOWS_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                     "Chrome/130.0.0.0 Safari/537.36")


def _bundle(**kw) -> FlowFingerprint:
    base = dict(flow_id="f", protocol="tcp", captured_at=datetime.datetime(2026, 1, 1), src_ip="10.0.0.1",
                dst_ip="93.184.216.34")
    base.update(kw)
    return FlowFingerprint(**base)


# --- the table ---------------------------------------------------------------

def test_tcp_option_layout_identifies_the_os_family():
    assert tcp_os_family(JA4T_WINDOWS, [117])[0] == {WINDOWS}
    assert tcp_os_family(JA4T_LINUX, [52])[0] == {LINUX}
    assert tcp_os_family("62727_2-4-8-1-3_8961_7", [64])[0] == {LINUX}   # AWS Linux 2: other window/MSS, same layout
    assert tcp_os_family(JA4T_MAC, [58])[0] == {APPLE}
    assert tcp_os_family(JA4T_MAC, None)[0] == {APPLE}                   # no TTL -> layout alone


def test_ttl_band_alone_is_used_for_quic():
    assert tcp_os_family(None, [119])[0] == {WINDOWS}
    assert tcp_os_family(None, [57])[0] == {LINUX, APPLE}
    assert tcp_os_family(None, [250])[0] is None                         # 255: not a client OS in the table


def test_layout_and_ttl_that_disagree_are_not_guessed():
    families, why = tcp_os_family(JA4T_WINDOWS, [60])                    # Windows options, TTL started at 64
    assert families is None and "not guessing" in why


def test_unknown_layout_is_unknown():
    families, why = tcp_os_family("5744_2_1436_00", [64])                # LIFX bulb
    assert families is None and "not in the OS table" in why


def test_initial_ttl_bands():
    assert [initial_ttl(t) for t in (1, 64, 65, 128, 129, 255)] == [64, 64, 128, 128, 255, 255]


def test_user_agent_platforms():
    assert user_agent_os_family(CHROME_WINDOWS_UA) == WINDOWS
    assert user_agent_os_family("Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/130.0") == LINUX
    assert user_agent_os_family("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604.1") == APPLE
    assert user_agent_os_family("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15") == APPLE
    assert user_agent_os_family("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) Chrome/130.0") == LINUX
    assert user_agent_os_family("Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Firefox/121.0") == LINUX
    assert user_agent_os_family("curl/8.4.0") is None
    assert user_agent_os_family(None) is None


def test_microsoft_ncsi_is_not_chromeos():
    """Regression: 'Microsoft NCSI' contains 'cros'. Substring matching made
    the Windows connectivity probe in FoxIO's ssh2.pcapng a ChromeOS claim
    from a Windows TCP stack -- a false failure on real traffic."""
    assert user_agent_os_family("Microsoft NCSI") is None
    assert check(_bundle(ja4t=JA4T_WINDOWS, originator_ttls=[128], user_agent="Microsoft NCSI")).applicable is False


def test_only_single_os_tls_stacks_carry_os_information():
    assert tls_stack_os_family(SAFARI_JA4) == (APPLE, "Safari / Apple network stack")
    assert tls_stack_os_family("t13i2013h2_a09f3c656075_14788d8d241b")[0] == APPLE
    assert tls_stack_os_family(CHROME_JA4) is None                       # Chrome runs everywhere
    # WinINET's JA4 is identical to Go's (FoxIO), so SChannel is NOT listed.
    assert tls_stack_os_family("t12d190800_d83cc789557e_7af1ed941c26") is None


def test_table_module_imports_nothing_outside_the_core():
    tree = ast.parse(Path("crosslayer/detection/os_stack_table.py").read_text())
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert not any(name.startswith(("crosslayer.reference", "crosslayer.storage", "crosslayer.explanation")) for name in imported)


# --- the check ----------------------------------------------------------------

def test_impersonator_linux_kernel_claiming_windows_fails():
    result = check(_bundle(ja4t=JA4T_LINUX, originator_ttls=[52], ja4=CHROME_JA4, user_agent=CHROME_WINDOWS_UA))
    assert result.applicable and not result.passed and result.severity == "moderate"
    assert result.evidence["tcp_os"] == [LINUX] and result.evidence["mismatches"]


def test_safari_hello_from_linux_fails_without_decryption():
    result = check(_bundle(ja4t=JA4T_LINUX, originator_ttls=[55], ja4=SAFARI_JA4))
    assert result.applicable and not result.passed
    assert result.evidence["claims"][0]["layer"] == "tls"


def test_genuine_safari_on_mac_passes():
    ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15"
    result = check(_bundle(ja4t=JA4T_MAC, originator_ttls=[58], ja4=SAFARI_JA4, user_agent=ua))
    assert result.applicable and result.passed and len(result.evidence["claims"]) == 2


def test_safari_ua_with_windows_tcp_fails_even_if_tls_is_chrome():
    ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15"
    assert not check(_bundle(ja4t=JA4T_WINDOWS, originator_ttls=[120], ja4=CHROME_JA4, user_agent=ua)).passed


def test_no_os_claim_or_unknown_tcp_is_inapplicable():
    # Encrypted Chrome: no User-Agent, cross-platform TLS -> nothing claims an OS.
    assert not check(_bundle(ja4t=JA4T_LINUX, originator_ttls=[52], ja4=CHROME_JA4)).applicable
    # A claim, but the TCP stack isn't one the table knows.
    assert not check(_bundle(ja4t="5744_2_1436_00", originator_ttls=[64], user_agent=CHROME_WINDOWS_UA)).applicable


def test_quic_windows_ttl_vs_mac_user_agent_fails():
    ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/130.0"
    assert not check(_bundle(protocol="udp", originator_ttls=[118], user_agent=ua)).passed
    assert check(_bundle(protocol="udp", originator_ttls=[57], user_agent=ua)).passed


# --- real captures -------------------------------------------------------------

def _real(pcap: str, sidecar: bool = False):
    path = DATA / "pcap" / pcap
    keylog, _ = resolve_keylog(path, path.with_name(path.name + ".keys.log") if sidecar else None)
    return build_flow_fingerprints(list(create_flows(load_pcap(str(path))).values()), keylog)


def test_real_chrome_on_mac_passes_on_tcp_and_quic():
    bundles = {b.protocol: b for b in _real("chrome-cloudflare-quic-with-secrets.pcapng")}
    tcp, quic = check(bundles["tcp"]), check(bundles["udp"])
    assert tcp.applicable and tcp.passed and tcp.evidence["tcp_os"] == [APPLE]
    assert quic.applicable and quic.passed and quic.evidence["tcp_os"] == [APPLE, LINUX]   # TTL band only


def test_real_chrome_on_windows_passes():
    (bundle,) = _real("http2-with-cookies-stream0.pcap", sidecar=True)
    result = check(bundle)
    assert result.applicable and result.passed and result.evidence["tcp_os"] == [WINDOWS]


def test_no_false_failures_on_real_captures():
    for pcap in ("ssh2.pcapng", "single-packets.pcap", "latest.pcapng"):
        assert all(check(b).passed for b in _real(pcap)), pcap


# --- TCP options vs TTL (separate warning sign) ---------------------------------

def test_linux_kernel_with_ttl_raised_to_windows_value_fails():
    from crosslayer.detection.consistency import check_tcp_options_match_ttl
    result = check_tcp_options_match_ttl(_bundle(ja4t=JA4T_LINUX, originator_ttls=[124]))
    assert result.applicable and not result.passed and result.severity == "minor"
    assert result.evidence["layout_os"] == LINUX and result.evidence["initial_ttl"] == 128
    # The OS check refuses to guess on the same flow -- the two don't double-count.
    assert not check(_bundle(ja4t=JA4T_LINUX, originator_ttls=[124], user_agent=CHROME_WINDOWS_UA)).applicable


def test_tcp_options_matching_ttl_pass_and_unknowns_are_inapplicable():
    from crosslayer.detection.consistency import check_tcp_options_match_ttl as tcp_check
    assert tcp_check(_bundle(ja4t=JA4T_WINDOWS, originator_ttls=[117])).passed
    assert tcp_check(_bundle(ja4t=JA4T_MAC, originator_ttls=[58])).passed
    assert not tcp_check(_bundle(ja4t=JA4T_MAC)).applicable                              # no TTL
    assert not tcp_check(_bundle(ja4t="5744_2_1436_00", originator_ttls=[64])).applicable  # unknown layout
    assert not tcp_check(_bundle(ja4t=JA4T_LINUX, originator_ttls=[250])).applicable     # 255 start
    assert not tcp_check(_bundle(protocol="udp", originator_ttls=[64])).applicable         # QUIC: no SYN


def test_tcp_options_match_ttl_on_real_captures():
    from crosslayer.detection.consistency import check_tcp_options_match_ttl as tcp_check
    for pcap in ("chrome-cloudflare-quic-with-secrets.pcapng", "ssh2.pcapng", "latest.pcapng", "single-packets.pcap"):
        assert all(tcp_check(b).passed for b in _real(pcap)), pcap
