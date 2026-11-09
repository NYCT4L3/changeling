"""scripts/capture_labeled.py: plans and label entries (the sudo/tcpdump part isn't unit-tested)."""

import importlib.util
from pathlib import Path

import pytest

from changeling.evaluation.real_captures import load_labels

_SPEC = importlib.util.spec_from_file_location("capture_labeled", Path("scripts/capture_labeled.py"))
cap = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cap)

URLS = ["https://example.com/", "https://www.wikipedia.org/x"]


def test_every_listed_preset_builds_a_plan():
    for preset in cap.PRESETS:
        extra = dict(category="benign", targets=["*"], seconds=5) if preset == "capture-only" else {}
        plan = cap.build_plan(preset, URLS, **extra)
        assert plan.category in ("benign", "spoofed", "anomalous", "unknown") and plan.targets


def test_spoof_presets_target_only_the_fetched_hosts_and_expect_an_alert():
    plan = cap.build_plan("spoof-safari-on-linux", URLS)
    assert plan.targets == ["example.com", "www.wikipedia.org"] and plan.expect == "SUSPICIOUS"
    assert all(c[0].endswith("curl_safari180") for c in plan.commands)
    windows = cap.build_plan("spoof-chrome-windows-ua", URLS)
    assert any("Windows NT" in arg for arg in windows.commands[0])


def test_domain_fronting_sends_another_host_header_to_the_first_url_only():
    plan = cap.build_plan("spoof-domain-fronting", URLS, front_host="front.example")
    assert plan.targets == ["example.com"] and plan.expect == "FLAGGED"
    assert plan.commands == [["curl", "-s", "-o", "/dev/null", "--max-time", "20", "-H", "Host: front.example",
                              "https://example.com/"]]


def test_mitm_captures_the_client_side_on_loopback():
    plan = cap.build_plan("anomalous-mitm", URLS)
    assert plan.iface == "lo" and "8080" in plan.bpf and plan.mitm and plan.category == "anomalous"


def test_capture_only_requires_an_explicit_label():
    with pytest.raises(SystemExit):
        cap.build_plan("capture-only", URLS)


def test_appended_entries_load_back_through_the_evaluator(tmp_path):
    labels = tmp_path / "labels.yaml"
    for preset in ("spoof-safari-on-linux", "benign-chromium"):
        plan = cap.build_plan(preset, URLS)
        cap.append_label(labels, cap.label_entry(plan, f"{preset}-1", tmp_path / f"{preset}.pcap",
                                                 tmp_path / f"{preset}.keys.log"))
    loaded = load_labels(labels)
    assert [l.name for l in loaded] == ["spoof-safari-on-linux-1", "benign-chromium-1"]
    assert loaded[0].category == "spoofed" and loaded[0].expect == "SUSPICIOUS"
    assert loaded[1].targets == ["*"] and loaded[1].keylog == tmp_path / "benign-chromium.keys.log"


# --- tcpdump lifecycle (fake tcpdump, no sudo) -----------------------------------
# Regression: under sudo >= 1.9.14 (use_pty) tcpdump's stderr never reached our
# pipe, startup timed out and the client never ran. Readiness now comes from a log
# file written by a shell redirect, and tcpdump is always stopped.

import os
import stat


def _fake_tcpdump(tmp_path, body):
    script = tmp_path / "fake-tcpdump"
    script.write_text("#!/bin/sh\n" + body)
    script.chmod(0o755)
    return str(script)


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_tcpdump_is_detected_through_the_log_and_stopped(tmp_path):
    fake = _fake_tcpdump(tmp_path, 'echo "tcpdump: listening on $2, link-type EN10MB" >&2\n'
                                   'trap \'echo "3 packets captured" >&2; exit 0\' INT\n'
                                   'while :; do sleep 0.1; done\n')
    work = tmp_path / "work"
    work.mkdir()
    dump = cap.Tcpdump(work, sudo=(), tcpdump=fake, ready_timeout=5)
    dump.start("lo", tmp_path / "x.pcap", "tcp", "me")
    pid = int(dump.pidfile.read_text())
    assert _alive(pid)
    dump.stop()
    assert dump.proc.poll() is not None and not _alive(pid)
    assert "3 packets captured" in dump.log.read_text()


def test_tcpdump_failure_shows_its_message(tmp_path):
    fake = _fake_tcpdump(tmp_path, 'echo "tcpdump: wlo9: No such device exists" >&2\nexit 1\n')
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(SystemExit, match="No such device"):
        cap.Tcpdump(work, sudo=(), tcpdump=fake, ready_timeout=5).start("wlo9", tmp_path / "x.pcap", "tcp", "me")


def test_tcpdump_that_never_gets_ready_is_killed_not_orphaned(tmp_path):
    # this fake ignores SIGINT (bash waiting on a child), so it also covers the TERM escalation
    fake = _fake_tcpdump(tmp_path, "while :; do sleep 0.1; done\n")
    work = tmp_path / "work"
    work.mkdir()
    dump = cap.Tcpdump(work, sudo=(), tcpdump=fake, ready_timeout=0.5)
    with pytest.raises(SystemExit, match="did not report"):
        dump.start("lo", tmp_path / "x.pcap", "tcp", "me")
    assert dump.proc.poll() is not None and not _alive(int(dump.pidfile.read_text()))


def test_tcpdump_gets_no_terminal_and_a_private_umask(tmp_path):
    fake = _fake_tcpdump(tmp_path, 'touch "$4"; [ -t 0 ] || [ -t 1 ] && echo TTY >&2\n'
                                   'echo "listening on $2" >&2\ntrap "exit 0" INT\nwhile :; do sleep 0.1; done\n')
    work = tmp_path / "work"
    work.mkdir()
    dump = cap.Tcpdump(work, sudo=(), tcpdump=fake, ready_timeout=5)
    dump.start("lo", tmp_path / "x.pcap", "tcp", "me")
    dump.stop()
    assert "TTY" not in dump.log.read_text()
    assert stat.S_IMODE((tmp_path / "x.pcap").stat().st_mode) == 0o600


# --- regressions from the user's first full capture run (2026-11-04) ----------------

def test_python_preset_writes_its_key_log_despite_isolated_mode(tmp_path):
    # `python -I` ignores SSLKEYLOGFILE; the preset must set the key log itself.
    import socket
    import ssl
    import subprocess
    import threading

    from tests.tls_sessions import _write_cert

    cert, key = _write_cert(tmp_path, "localhost")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]

    def serve():
        conn, _ = server.accept()
        try:
            ctx.wrap_socket(conn, server_side=True).close()
        except (ssl.SSLError, OSError):
            pass

    threading.Thread(target=serve, daemon=True).start()
    keylog = tmp_path / "py.keys.log"
    plan = cap.build_plan("benign-python", [f"https://127.0.0.1:{port}/"])
    env = dict(os.environ, SSLKEYLOGFILE=str(keylog))
    subprocess.run(plan.commands[0], env=env, capture_output=True, timeout=30)
    server.close()
    assert keylog.is_file() and keylog.stat().st_size > 0   # handshake secrets written (cert check fails later)


def test_mitm_uses_the_port_it_was_given():
    plan = cap.build_plan("anomalous-mitm", URLS, mitm_port=48123)
    assert plan.mitm_port == 48123 and plan.bpf == "tcp port 48123"
    assert "http://127.0.0.1:48123" in plan.commands[0]
    assert cap.free_port() > 0


def test_mitmdump_that_cannot_bind_is_reported_not_mistaken_for_ready(tmp_path, monkeypatch):
    # Regression: another service held 8080; mitmdump exited, but the port answered, so curl
    # talked to the wrong server and --cacert pointed at a CA that was never created.
    fake = _fake_tcpdump(tmp_path, 'echo "address already in use" >&2\nexit 1\n')
    monkeypatch.setattr(cap, "mitm_ca_path", lambda: tmp_path / "ca.pem")
    with pytest.raises(SystemExit, match="already in use"):
        cap.start_mitmdump(cap.free_port(), binary=fake, seconds=5)


def test_mitmdump_without_its_ca_is_not_ready(tmp_path, monkeypatch):
    import socket

    held = socket.socket()
    held.bind(("127.0.0.1", 0))
    held.listen()                                   # port answers, process alive, but no CA file
    fake = _fake_tcpdump(tmp_path, "trap 'exit 0' TERM\nwhile :; do sleep 0.1; done\n")
    monkeypatch.setattr(cap, "mitm_ca_path", lambda: tmp_path / "missing-ca.pem")
    try:
        with pytest.raises(SystemExit, match="did not come up"):
            cap.start_mitmdump(held.getsockname()[1], binary=fake, seconds=1)
    finally:
        held.close()


def test_empty_key_log_or_capture_is_not_labeled(tmp_path):
    pcap, keylog = tmp_path / "c.pcap", tmp_path / "c.keys.log"
    pcap.write_bytes(b"\0" * 24)
    keylog.write_text("")
    assert "empty" in cap.capture_problem(pcap, keylog)
    pcap.write_bytes(b"\0" * 500)
    assert "key log is empty" in cap.capture_problem(pcap, keylog)
    keylog.write_text("CLIENT_RANDOM aa bb\n")
    assert cap.capture_problem(pcap, keylog) is None
    assert cap.capture_problem(pcap, None) is None          # capture-only has no key log


def test_mitm_browser_preset_is_interactive_on_loopback_and_in_scope():
    plan = cap.build_plan("anomalous-mitm-browser", URLS, mitm_port=40123)
    assert plan.interactive and plan.mitm and plan.iface == "lo" and plan.bpf == "tcp port 40123"
    assert plan.category == "anomalous" and plan.expect is None and plan.targets == ["*"]


def test_chromium_command_trusts_only_the_given_ca_key(tmp_path):
    import base64, hashlib
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test CA")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    pem = tmp_path / "ca.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    expected = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    assert cap.spki_sha256_b64(pem) == expected

    command = cap.chromium_command(tmp_path / "p", tmp_path / "k.log", URLS, proxy_port=40123, trusted_spki=expected)
    assert "--proxy-server=http://127.0.0.1:40123" in command
    assert f"--ignore-certificate-errors-spki-list={expected}" in command
    assert f"--user-data-dir={tmp_path / 'p'}" in command and command[-2:] == URLS
    plain = cap.chromium_command(tmp_path / "p", tmp_path / "k.log", URLS)
    assert not any(a.startswith(("--proxy-server", "--ignore-certificate")) for a in plain)
