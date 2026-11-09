"""Live capture against the REAL dumpcap on loopback (M5).

Skipped unless dumpcap is installed and may capture on `lo` (Arch: `sudo pacman -S
wireshark-cli && sudo usermod -aG wireshark $USER`, then log in again). Needs no root:
the permission is the OS's one-time Wireshark step. One real `openssl s_client` <->
`s_server` session on 127.0.0.1 is captured; the merged capture.pcap must hold a TLS flow.
"""

import shutil
import threading
import time

import pytest

from crosslayer.capture import live
from crosslayer.capture.flow_manager import create_flows
from crosslayer.capture.traffic_capture import load_pcap
from crosslayer.fingerprinting.bundle import build_flow_fingerprints

_READY = live.dumpcap_command() is not None and live.capture_readiness("lo").ok

pytestmark = [
    pytest.mark.skipif(not _READY, reason="dumpcap can't capture on lo (install wireshark-cli, join the wireshark group)"),
    pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI not installed"),
]


def test_real_dumpcap_on_loopback_captures_a_tls_session(tmp_path):
    from tests.openssl_cli_sessions import make_cli_session

    capture = live.LiveCapture(live.dumpcap_command(), "lo", tmp_path / "live", window_s=10, max_minutes=1,
                               capture_filter="tcp")
    capture.start()
    done = threading.Event()

    def traffic():
        time.sleep(0.5)
        try:
            make_cli_session(tmp_path / "tls")
        finally:
            time.sleep(1.0)
            done.set()

    threading.Thread(target=traffic, daemon=True).start()
    deadline = time.monotonic() + 30
    result = live.run_live_session(capture, horizon_s=600, keylog_path=None, on_preview=lambda *a: None,
                                   should_stop=lambda: done.is_set() or time.monotonic() > deadline, poll_s=0.2)
    assert result.error is None, result.error
    bundles = build_flow_fingerprints(create_flows(load_pcap(str(result.merged_path))).values())
    assert any(b.ja4 for b in bundles), "no TLS ClientHello in the merged live capture"


def test_real_dumpcap_bad_filter_fails_at_start(tmp_path):
    """Real dumpcap prints "Capturing on" before compiling the filter; start() must still raise."""
    capture = live.LiveCapture(live.dumpcap_command(), "lo", tmp_path / "bad", window_s=10, max_minutes=1,
                               capture_filter="tcp port nope")
    with pytest.raises(live.LiveCaptureError):
        capture.start()
    assert not capture.alive
