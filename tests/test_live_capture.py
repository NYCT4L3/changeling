"""Live capture (M5): dumpcap ring buffer + rolling preview passes.

No root, no real dumpcap and no real interface: tests/fake_dumpcap.py stands in
for dumpcap, run through sys.executable."""

import shutil
from pathlib import Path

import pytest
from scapy.all import rdpcap

from changeling.capture import live
from changeling.capture.live import (Interface, fix_lines_for, horizon_files, load_packets, parse_interfaces,
                              ring_files)
from changeling.capture.traffic_capture import load_pcap, prepare_packets, read_packets_tolerant

ROOT = Path(__file__).resolve().parent.parent
CAPTURE = ROOT / "tests" / "data" / "foxio_ja4" / "pcap" / "tls-sni.pcapng"   # public sample; never a private capture


# ---------------------------------------------------------------- pure helpers

def test_parse_interfaces_linux_and_windows():
    text = "1. wlo1\n2. lo (Loopback)\n3. \\Device\\NPF_{AB-12} (Intel(R) Wi-Fi 6 AX201 160MHz)\n"
    got = parse_interfaces(text)
    assert [i.name for i in got] == ["wlo1", "lo", "\\Device\\NPF_{AB-12}"]
    assert [i.description for i in got] == ["", "Loopback", "Intel(R) Wi-Fi 6 AX201 160MHz"]
    assert got[0] == Interface("wlo1", "")


def test_parse_interfaces_ignores_noise():
    assert parse_interfaces("Capturing...\n\n1. eth0\nwarning: x\n") == [Interface("eth0", "")]


def test_fix_lines_debian_family():
    lines = fix_lines_for("no_permission", "Linux", {"ID": "ubuntu", "ID_LIKE": "debian"})
    text = "\n".join(lines)
    assert "sudo dpkg-reconfigure wireshark-common" in text
    assert "sudo usermod -aG wireshark $USER" in text


def test_fix_lines_arch_has_no_dpkg():
    text = "\n".join(fix_lines_for("no_permission", "Linux", {"ID": "arch"}))
    assert "sudo usermod -aG wireshark $USER" in text
    assert "dpkg" not in text


def test_fix_lines_windows_npcap():
    lines = fix_lines_for("no_permission", "Windows", {})
    assert any("Restrict Npcap driver's access to Administrators only" in line for line in lines)


def test_fix_lines_dumpcap_missing():
    linux = "\n".join(fix_lines_for("dumpcap_missing", "Linux", {"ID": "fedora"}))
    assert "wireshark-cli" in linux
    assert "wireshark.org" in "\n".join(fix_lines_for("dumpcap_missing", "Windows", {}))
    debian = "\n".join(fix_lines_for("dumpcap_missing", "Linux", {"ID": "debian"}))
    assert "tshark" in debian or "wireshark-common" in debian


def test_fix_lines_unknown_system_is_generic():
    lines = fix_lines_for("no_permission", "Plan9", {})
    assert lines and "Wireshark" in " ".join(lines)


def test_fix_lines_bad_interface():
    assert fix_lines_for("bad_interface", "Linux", {"ID": "arch"})


def test_horizon_files():
    a, b, c = Path("a"), Path("b"), Path("c")
    files = [(a, 100.0), (b, 130.0), (c, 160.0)]
    assert horizon_files(files, horizon_s=60, now_ts=165) == [b, c]
    assert horizon_files(files, horizon_s=1000, now_ts=165) == [a, b, c]
    assert horizon_files([], horizon_s=60, now_ts=165) == []


def test_ring_files_sorted_by_sequence(tmp_path):
    for name in ("live_00010_20261109143010.pcapng", "live_00009_20261109143100.pcapng",
                 "dumpcap.log", "capture.pcap", "live_1_x.pcapng"):
        (tmp_path / name).write_bytes(b"")
    assert [p.name for p in ring_files(tmp_path)] == ["live_00009_20261109143100.pcapng",
                                                       "live_00010_20261109143010.pcapng"]


def test_load_packets_tolerates_truncation_and_junk(tmp_path):
    whole = tmp_path / "a.pcap"
    shutil.copy(CAPTURE, whole)
    data = CAPTURE.read_bytes()
    cut = tmp_path / "b.pcap"
    cut.write_bytes(data[: len(data) // 2 + 7])          # cut mid-record
    junk = tmp_path / "c.pcap"
    junk.write_bytes(b"not a capture at all")
    full = len(rdpcap(str(CAPTURE)))

    packets, warnings = load_packets([whole, cut, junk])
    assert full < len(packets) < 2 * full
    assert len(warnings) == 2
    assert "b.pcap" in warnings[0] and "c.pcap" in warnings[1]


def test_load_pcap_unchanged_by_split():
    assert len(load_pcap(str(CAPTURE))) == len(prepare_packets(read_packets_tolerant(str(CAPTURE))))
    assert len(load_pcap(str(CAPTURE))) == len(rdpcap(str(CAPTURE)))


def test_find_dumpcap_uses_path(monkeypatch, tmp_path):
    exe = tmp_path / "dumpcap"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert live.find_dumpcap() == exe
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    monkeypatch.setattr(live.platform, "system", lambda: "Linux")
    assert live.find_dumpcap() is None


# ---------------------------------------------------------------- fake dumpcap, LiveCapture, readiness

import json
import os
import sys
import time

from scapy.all import wrpcap

from changeling.capture.live import LiveCapture, LiveCaptureError, capture_readiness

FAKE = [sys.executable, str(Path(__file__).resolve().parent / "fake_dumpcap.py")]


@pytest.fixture
def sources(tmp_path):
    """capture.pcap cut into 3 consecutive slices (one per fake ring file)."""
    packets = rdpcap(str(CAPTURE))
    third = len(packets) // 3
    paths = []
    for n, chunk in enumerate((packets[:third], packets[third:2 * third], packets[2 * third:])):
        path = tmp_path / f"src{n}.pcap"
        wrpcap(str(path), chunk)
        paths.append(path)
    return paths


@pytest.fixture
def fake_env(monkeypatch, sources):
    monkeypatch.setenv("FAKE_DUMPCAP_SOURCES", os.pathsep.join(str(p) for p in sources))
    monkeypatch.setenv("FAKE_DUMPCAP_TICK", "0.2")
    monkeypatch.delenv("FAKE_DUMPCAP_MODE", raising=False)
    return monkeypatch


def test_readiness_ok(fake_env):
    ready = capture_readiness("wlo1", FAKE)
    assert ready.ok and ready.problem is None and ready.platform


def test_readiness_denied(fake_env):
    fake_env.setenv("FAKE_DUMPCAP_MODE", "denied")
    ready = capture_readiness("wlo1", FAKE)
    assert not ready.ok and ready.problem == "no_permission" and ready.fix_lines


def test_readiness_bad_interface(fake_env):
    ready = capture_readiness("eth9", FAKE)
    assert ready.problem == "bad_interface"


def test_readiness_no_interfaces(fake_env):
    fake_env.setenv("FAKE_DUMPCAP_IFACES", "")
    assert capture_readiness(None, FAKE).problem == "no_interfaces"


def test_readiness_dumpcap_missing(monkeypatch):
    monkeypatch.setattr(live, "find_dumpcap", lambda: None)
    monkeypatch.setattr(live, "DUMPCAP_INSTALL_PATHS", ())
    ready = capture_readiness(None)
    assert ready.problem == "dumpcap_missing" and ready.fix_lines


def test_LiveCapture_rotates_and_stops(fake_env, tmp_path):
    out = tmp_path / "live"
    out.mkdir()
    cap = LiveCapture(FAKE, "wlo1", out, window_s=30)
    cap.start()
    try:
        deadline = time.monotonic() + 2
        while not cap.closed_files() and time.monotonic() < deadline:
            time.sleep(0.05)
        closed = cap.closed_files()
        assert closed and cap.alive
        assert ring_files(out)[-1] not in closed            # the newest is still being written
    finally:
        cap.stop()
    assert not cap.alive and cap.returncode == 0
    assert cap.closed_files() == ring_files(out) and len(ring_files(out)) >= 2
    assert "Capturing on" in cap.error_text()


def test_LiveCapture_bad_filter_raises_dumpcaps_message(fake_env, tmp_path):
    fake_env.setenv("FAKE_DUMPCAP_MODE", "badfilter")
    cap = LiveCapture(FAKE, "wlo1", tmp_path, capture_filter="tcp port nope")
    with pytest.raises(LiveCaptureError, match="Invalid capture filter"):
        cap.start()
    assert not cap.alive


def test_argv_is_a_list_with_the_exact_iface(fake_env, tmp_path):
    argv_file = tmp_path / "argv.json"
    fake_env.setenv("FAKE_DUMPCAP_ARGV", str(argv_file))
    fake_env.setenv("FAKE_DUMPCAP_IFACES", "\\Device\\NPF_{AB-12} (Intel(R) Wi-Fi)")
    cap = LiveCapture(FAKE, "\\Device\\NPF_{AB-12}", tmp_path, window_s=30, max_minutes=60,
                      capture_filter="tcp or udp")
    cap.start()
    cap.stop()
    argv = json.loads(argv_file.read_text())
    assert argv[argv.index("-i") + 1] == "\\Device\\NPF_{AB-12}"
    assert argv[argv.index("-f") + 1] == "tcp or udp"
    assert "duration:30" in argv and "duration:3600" in argv


# ---------------------------------------------------------------- the live session loop

from changeling.capture.flow_manager import create_flows
from changeling.capture.live import LiveResult, LiveStats, read_keylog_safely, run_live_session
from changeling.pipeline import run_pipeline_from_flows


def _start(tmp_path, **kw):
    out = tmp_path / "live"
    cap = LiveCapture(FAKE, "wlo1", out, **kw)
    cap.start()
    return cap, out


def _session(cap, *, stop_after=None, keylog_path=None, horizon_s=600):
    previews = []

    def on_preview(out, bundles, stats):
        previews.append((out, bundles, stats))

    def should_stop():
        return stop_after is not None and len(previews) >= stop_after

    try:
        result = run_live_session(cap, horizon_s=horizon_s, keylog_path=keylog_path, on_preview=on_preview,
                                  should_stop=should_stop, poll_s=0.05)
    finally:
        cap.stop()
    return result, previews


def _verdicts(out):
    return sorted((r.session_id, r.verdict) for r in out.results)


def test_session_previews_store_nothing_and_merge_at_stop(fake_env, tmp_path):
    cap, out_dir = _start(tmp_path)
    result, previews = _session(cap, stop_after=2)
    assert len(previews) >= 2
    assert all(out.run_id is None for out, _, _ in previews)
    assert not list(tmp_path.rglob("*.jsonl")) and not list(tmp_path.rglob("*.db"))
    assert isinstance(result, LiveResult) and result.error is None
    assert result.merged_path.name == "capture.pcap" and result.merged_path.exists()
    ring_total = sum(len(rdpcap(str(p))) for p in ring_files(out_dir))
    assert len(rdpcap(str(result.merged_path))) == ring_total == result.packets
    stats = previews[-1][2]
    assert isinstance(stats, LiveStats) and stats.windows >= 2 and stats.packets > 0
    assert stats.out_dir == str(out_dir) and stats.last_pass_at.endswith("Z")


def test_session_final_verdicts_equal_last_full_preview(fake_env, sources, tmp_path):
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(sources[0].read_bytes()[:24])          # header only: the 4th window carries nothing
    fake_env.setenv("FAKE_DUMPCAP_SOURCES", os.pathsep.join(str(p) for p in [*sources, empty]))
    cap, _ = _start(tmp_path)
    previews = []

    def on_preview(out, bundles, stats):
        previews.append((out, stats))

    try:
        result = run_live_session(cap, horizon_s=3600, keylog_path=None, on_preview=on_preview,
                                  should_stop=lambda: bool(previews) and previews[-1][1].windows >= 3, poll_s=0.05)
    finally:
        cap.stop()
    final = run_pipeline_from_flows(create_flows(load_pcap(str(result.merged_path))).values())
    assert final.results
    assert _verdicts(final) == _verdicts(previews[-1][0])


def test_session_stop_before_first_window_closes(fake_env, tmp_path):
    cap, _ = _start(tmp_path)
    result = run_live_session(cap, horizon_s=600, keylog_path=None, on_preview=lambda *a: None,
                              should_stop=lambda: True, poll_s=0.05)
    assert result.merged_path.exists() and result.error is None
    load_pcap(str(result.merged_path))                       # readable, whatever it holds


def test_session_with_no_ring_files_at_all(fake_env, tmp_path):
    fake_env.setenv("FAKE_DUMPCAP_SOURCES", "")
    cap, _ = _start(tmp_path)
    result = run_live_session(cap, horizon_s=600, keylog_path=None, on_preview=lambda *a: None,
                              should_stop=lambda: True, poll_s=0.05)
    assert result.packets == 0 and result.merged_path.exists()
    assert load_pcap(str(result.merged_path)) == []


def test_session_dumpcap_dies(fake_env, tmp_path):
    fake_env.setenv("FAKE_DUMPCAP_MODE", "die_after=1")
    cap, out_dir = _start(tmp_path)
    result, _ = _session(cap)                                # never asked to stop: dumpcap exits by itself
    assert "interface went down" in result.error
    assert result.packets == len(rdpcap(str(ring_files(out_dir)[0]))) > 0


@pytest.mark.parametrize("kind", ["directory", "missing", "junk"])
def test_session_bad_keylog_warns_and_carries_on(fake_env, tmp_path, kind):
    path = {"directory": tmp_path, "missing": tmp_path / "nope.log", "junk": tmp_path / "junk.log"}[kind]
    if kind == "junk":
        path.write_text("this is not a key log\n")
    cap, _ = _start(tmp_path)
    result, previews = _session(cap, stop_after=1, keylog_path=str(path))
    assert previews and previews[-1][2].keylog_warning
    assert result.keylog_warning


def test_read_keylog_safely():
    assert read_keylog_safely(None) == (None, None)


def test_session_slow_pass_never_queues(fake_env, sources, tmp_path, monkeypatch):
    fake_env.setenv("FAKE_DUMPCAP_SOURCES", os.pathsep.join(str(p) for p in sources * 2))
    real = live.run_pipeline
    busy = []

    def slow(*args, **kwargs):
        assert not busy, "passes overlapped"
        busy.append(1)
        time.sleep(0.5)
        busy.pop()
        return real(*args, **kwargs)

    monkeypatch.setattr(live, "run_pipeline", slow)
    cap, _ = _start(tmp_path)
    result, previews = _session(cap, stop_after=2)
    windows = [stats.windows for _, _, stats in previews]
    assert windows == sorted(set(windows))                   # strictly increasing
    assert windows[-1] - windows[0] >= 2                      # skipped to the newest files, no queued pass


def test_session_preview_error_never_costs_the_final_run(fake_env, tmp_path, monkeypatch):
    real = live.run_pipeline
    calls = []

    def flaky(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise MemoryError("preview blew up")
        return real(*args, **kwargs)

    monkeypatch.setattr(live, "run_pipeline", flaky)
    cap, _ = _start(tmp_path)
    result, previews = _session(cap, stop_after=1)
    assert len(calls) >= 2 and previews                      # the next window still previewed
    assert result.merged_path.exists() and result.packets > 0
    assert any("preview blew up" in w for w in result.warnings)


def test_session_stops_at_the_size_limit(fake_env, sources, tmp_path):
    fake_env.setenv("FAKE_DUMPCAP_SOURCES", os.pathsep.join(str(p) for p in sources * 3))
    cap, out_dir = _start(tmp_path)
    limit = sources[0].stat().st_size + 1
    try:
        result = run_live_session(cap, horizon_s=600, keylog_path=None, on_preview=lambda *a: None,
                                  should_stop=lambda: False, poll_s=0.05, max_bytes=limit)
    finally:
        cap.stop()
    assert any("size limit" in w for w in result.warnings)
    assert result.windows < 9 and result.error is None
    assert len(rdpcap(str(result.merged_path))) == result.packets > 0


def test_dumpcap_installed_but_not_executable_is_a_permission_problem(monkeypatch, tmp_path):
    """Arch/Fedora/Debian install dumpcap root:wireshark 0750: before the user joins the group
    (and logs in again) `which` can't see it. That is "no permission", not "not installed"."""
    locked = tmp_path / "dumpcap"
    locked.write_text("#!/bin/sh\n")
    locked.chmod(0o640)
    monkeypatch.setattr(live, "find_dumpcap", lambda: None)
    monkeypatch.setattr(live, "DUMPCAP_INSTALL_PATHS", (str(tmp_path / "absent"), str(locked)))
    monkeypatch.setattr(live.platform, "system", lambda: "Linux")
    ready = capture_readiness("wlo1")
    assert ready.problem == "no_permission"
    assert "wireshark" in ready.detail and any("usermod" in line for line in ready.fix_lines)
    monkeypatch.setattr(live, "DUMPCAP_INSTALL_PATHS", (str(tmp_path / "absent"),))
    assert capture_readiness("wlo1").problem == "dumpcap_missing"


# ---- privacy: a live capture is the user's own traffic ----

@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_live_capture_files_are_owner_only(fake_env, tmp_path):
    """dumpcap writes its ring files 600; the merged capture.pcap (the same
    packets) and the log must not be more readable than they are, whatever the
    umask, and a folder LiveCapture creates is private too."""
    old = os.umask(0o022)
    try:
        cap, out_dir = _start(tmp_path)
        result, _ = _session(cap, stop_after=1)
    finally:
        os.umask(old)
    assert result.merged_path.stat().st_mode & 0o777 == 0o600
    assert cap.log_path.stat().st_mode & 0o777 == 0o600
    assert out_dir.stat().st_mode & 0o777 == 0o700


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_empty_live_capture_file_is_owner_only_too(tmp_path):
    old = os.umask(0o022)
    try:
        merged = tmp_path / "capture.pcap"
        assert live._merge_ring_files([], merged, []) == 0
    finally:
        os.umask(old)
    assert merged.stat().st_mode & 0o777 == 0o600 and rdpcap(str(merged)) is not None


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_an_existing_capture_folder_keeps_its_mode(fake_env, tmp_path):
    out = tmp_path / "mine"
    out.mkdir(mode=0o755)
    out.chmod(0o755)
    cap = LiveCapture(FAKE, "wlo1", out)
    cap.start()
    cap.stop()
    assert out.stat().st_mode & 0o777 == 0o755


# ---- small live-capture behaviours ----

def test_probe_failed_does_not_send_the_user_to_the_permission_steps():
    for system, release in (("Linux", {"ID": "arch"}), ("Linux", {"ID": "ubuntu"}), ("Windows", {})):
        lines = " ".join(fix_lines_for("probe_failed", system, release))
        assert "interface" in lines
        assert "usermod" not in lines and "dpkg-reconfigure" not in lines and "Npcap installer" not in lines


def test_readiness_probe_failure_keeps_dumpcaps_message(fake_env, monkeypatch):
    monkeypatch.setenv("FAKE_DUMPCAP_MODE", "ok")
    real = live.subprocess.run

    def run(argv, **kwargs):
        done = real(argv, **kwargs)
        if "-a" in argv:
            done.returncode, done.stderr = 1, "dumpcap: The capture session could not be initiated (That device is not up)."
        return done

    monkeypatch.setattr(live.subprocess, "run", run)
    r = capture_readiness("wlo1", FAKE)
    assert r.ok is False and r.problem == "probe_failed" and "not up" in r.detail
    assert not any("usermod" in line for line in r.fix_lines)


def test_dumpcap_output_is_read_as_utf8_whatever_the_locale(monkeypatch):
    seen = []

    class Done:
        returncode, stdout, stderr = 0, "1. wlo1 (Wi-Fi Ünïcode)\n", ""

    def run(argv, **kwargs):
        seen.append(kwargs)
        return Done()

    monkeypatch.setattr(live.subprocess, "run", run)
    assert live.list_interfaces(["dumpcap"])[0].name == "wlo1"
    assert seen[0].get("encoding") == "utf-8" and seen[0].get("errors") == "replace" and "text" not in seen[0]


def test_keylog_path_may_start_with_a_tilde(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "keys.log").write_text("CLIENT_RANDOM " + "ab" * 32 + " " + "cd" * 48 + "\n")
    keylog, warning = read_keylog_safely("~/keys.log")
    assert warning is None and len(keylog) == 1


def test_end_of_capture_keylog_warning_is_the_current_state(fake_env, tmp_path):
    """Keys that arrive after the last preview: the final analysis reads
    them, so the final warning must not still say "no TLS secrets"."""
    keys = tmp_path / "keys.log"
    keys.write_text("")
    cap, _ = _start(tmp_path)
    previews = []

    def on_preview(out, bundles, stats):
        previews.append(stats)
        keys.write_text("CLIENT_RANDOM " + "ab" * 32 + " " + "cd" * 48 + "\n")

    try:
        result = run_live_session(cap, horizon_s=600, keylog_path=str(keys), on_preview=on_preview,
                                  should_stop=lambda: bool(previews), poll_s=0.05)
    finally:
        cap.stop()
    assert previews[0].keylog_warning and result.keylog_warning is None


def test_a_failed_preview_is_reported_at_once(fake_env, tmp_path, monkeypatch):
    real = live.run_pipeline
    calls, statuses, previews = [], [], []

    def flaky(*args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise MemoryError("preview blew up")
        return real(*args, **kwargs)

    monkeypatch.setattr(live, "run_pipeline", flaky)
    cap, _ = _start(tmp_path)
    try:
        run_live_session(cap, horizon_s=600, keylog_path=None, on_preview=lambda *a: previews.append(a[2]),
                         should_stop=lambda: bool(statuses), poll_s=0.05, on_status=statuses.append)
    finally:
        cap.stop()
    assert any("preview blew up" in w for w in statuses[0].warnings)
    assert statuses[0].last_pass_at == previews[0].last_pass_at      # the last GOOD pass is still shown
