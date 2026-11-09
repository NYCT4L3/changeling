"""
Test helper (not a test module): REAL TLS sessions from the `openssl`
command-line tool, for features Python's ssl module can't produce -- TLS 1.3
cipher-suite choice (CCM), key-share groups (to force a HelloRetryRequest),
KeyUpdate, and TLS 1.2 CBC with/without encrypt-then-MAC.

`openssl s_server` and `openssl s_client` talk over 127.0.0.1 through a small
in-process relay that records the exact bytes each side sent; those bytes
become scapy TCP packets via tls_sessions._packets (same segmentation as
make_tls_session). No root, no packet capture, no external network. Tests
using it are skipped when the `openssl` binary is missing.

Timing: instead of fixed sleeps, each step waits until the relay has been
quiet for a short moment (or a timeout passes), so a session takes well
under a second on an idle machine.
"""

import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional

import pytest

from tests.tls_sessions import TLSSession, _packets, _write_cert

OPENSSL = shutil.which("openssl")
requires_openssl = pytest.mark.skipif(OPENSSL is None, reason="openssl command-line tool not installed")


class _Relay:
    def __init__(self, upstream_port: int):
        self.upstream_port = upstream_port
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.chunks: list[tuple[str, bytes]] = []
        self.last_activity = time.monotonic()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _forward(self, src: socket.socket, dst: socket.socket, direction: str) -> None:
        while True:
            try:
                data = src.recv(65536)
            except OSError:
                break
            if not data:
                break
            with self._lock:
                self.chunks.append((direction, data))
                self.last_activity = time.monotonic()
            try:
                dst.sendall(data)
            except OSError:
                break
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _run(self) -> None:
        self.listener.settimeout(10)
        try:
            client_side, _ = self.listener.accept()
        except OSError:
            return
        server_side = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=10)
        threads = [threading.Thread(target=self._forward, args=(client_side, server_side, "c"), daemon=True),
                   threading.Thread(target=self._forward, args=(server_side, client_side, "s"), daemon=True)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        client_side.close()
        server_side.close()

    def wait_quiet(self, min_chunks: int = 0, quiet: float = 0.15, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                enough = len(self.chunks) >= min_chunks
                idle = time.monotonic() - self.last_activity
            if enough and idle >= quiet:
                return
            time.sleep(0.02)

    def join(self) -> None:
        self._thread.join(5)
        self.listener.close()


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_listening(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("openssl s_server did not start")


def make_cli_session(tmp_path: Path, *, version: str = "1.3", ciphersuites: Optional[str] = None,
                     cipher: Optional[str] = None, client_groups: Optional[str] = None,
                     server_groups: Optional[str] = None, key_update: bool = False, no_etm: bool = False,
                     alpn: Optional[str] = "http/1.1", sni: str = "example.com",
                     request: bytes = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: cli-agent/1.0\r\n\r\n",
                     mss: int = 400) -> TLSSession:
    """Run one openssl s_client <-> s_server session and return its packets
    and key log. With key_update=True the client sends "K" (KeyUpdate,
    requesting the server update too) after the request; both sides then
    send more data, so records exist under the updated keys in both
    directions."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = _write_cert(tmp_path, sni)
    keylog_path = tmp_path / "keys.log"
    vflag = "-tls1_3" if version == "1.3" else "-tls1_2"

    server_port = _free_port()
    server_cmd = [OPENSSL, "s_server", "-accept", f"127.0.0.1:{server_port}", "-cert", str(cert_path),
                  "-key", str(key_path), "-naccept", "2", vflag, "-quiet"]
    common: list[str] = []
    if ciphersuites:
        common += ["-ciphersuites", ciphersuites]
    if cipher:
        common += ["-cipher", cipher]
    if no_etm:
        common += ["-no_etm"]
    if alpn:
        server_cmd += ["-alpn", alpn]
    if server_groups:
        server_cmd += ["-groups", server_groups]
    server = subprocess.Popen(server_cmd + common, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    client = None
    try:
        # -naccept 2: the readiness probe below uses up one accept.
        _wait_listening(server_port)
        relay = _Relay(server_port)
        client_cmd = [OPENSSL, "s_client", "-connect", f"127.0.0.1:{relay.port}", "-servername", sni,
                      "-keylogfile", str(keylog_path), vflag]
        if alpn:
            client_cmd += ["-alpn", alpn]
        if client_groups:
            client_cmd += ["-groups", client_groups]
        client = subprocess.Popen(client_cmd + common, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        relay.wait_quiet(min_chunks=4)

        def send(proc, data: bytes, min_chunks: int = 0) -> None:
            proc.stdin.write(data)
            proc.stdin.flush()
            relay.wait_quiet(min_chunks=min_chunks)

        # s_client sends stdin lines verbatim; a line that is exactly "K\n"
        # is a command (KeyUpdate + update_requested), not data.
        send(client, request + b"\n", len(relay.chunks) + 1)
        send(server, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok\n", len(relay.chunks) + 1)
        if key_update:
            send(client, b"K\n", len(relay.chunks) + 2)
            send(client, b"after-client-update\n", len(relay.chunks) + 1)
            send(server, b"after-server-update\n", len(relay.chunks) + 1)
        client.stdin.close()
        relay.wait_quiet()
        relay.join()
    finally:
        for proc in (client, server):
            if proc is not None:
                proc.kill()
                proc.wait(5)

    return TLSSession(_packets(relay.chunks, mss), keylog_path, alpn, version)
