#!/usr/bin/env python3
"""
Record ONE labeled client per capture, for `python -m changeling.cli evaluate-captures`.

    python scripts/capture_labeled.py --list
    python scripts/capture_labeled.py PRESET [--iface wlo1] [--url URL ...] [--seconds N] [--out captures]

What it does:
  1. `sudo -v` once (you type your password), then starts
     `sudo tcpdump ... -Z <you>`: tcpdump drops root right after opening the
     interface, so the pcap belongs to you.
  2. Runs the preset's client AS YOU (never as root) with SSLKEYLOGFILE set,
     so the capture can be decrypted later.
  3. Stops tcpdump and appends an entry to captures/labels.yaml with the
     category, expected verdict and target hostnames (see
     changeling/evaluation/real_captures.py for the format and why targets exist).

Only capture your own traffic. The .pcap and .keys.log files contain your
browsing and its session secrets: keep the captures/ folder private.

Tools: tcpdump (system), chromium, curl, mitmdump (`uv tool install
mitmproxy`), and curl-impersonate unpacked in tools/curl-impersonate/
(lexiforest/curl-impersonate release, x86_64-linux-gnu).
"""

import argparse
import base64
import datetime
import getpass
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
IMPERSONATE = ROOT / "tools" / "curl-impersonate"
DEFAULT_URLS = ["https://example.com/", "https://www.wikipedia.org/", "https://github.com/",
                "https://www.cloudflare.com/"]
DEFAULT_FILTER = "tcp port 443 or udp port 443 or tcp port 80 or port 53"
MITM_PORT = 8080   # default only; run() picks a free port (8080 was taken on the user's machine)
WINDOWS_CHROME_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                     "Chrome/146.0.0.0 Safari/537.36")


@dataclass
class Plan:
    preset: str
    category: str                      # benign | spoofed | anomalous | unknown
    expect: Optional[str]              # exact verdict expected, or None
    targets: list[str]
    commands: list[list[str]] = field(default_factory=list)
    iface: Optional[str] = None        # None = --iface / default route interface
    bpf: str = DEFAULT_FILTER
    seconds: Optional[float] = None    # capture-only presets
    interactive: bool = False          # waits for the user (e.g. closes the browser)
    keylog: bool = True
    mitm: bool = False
    mitm_port: int = MITM_PORT
    note: str = ""


def _hosts(urls: list[str]) -> list[str]:
    return sorted({urlsplit(u).hostname for u in urls if urlsplit(u).hostname})


def _curl_each(binary: str, urls: list[str], extra: tuple = ()) -> list[list[str]]:
    return [[binary, "-s", "-o", "/dev/null", "--max-time", "20", *extra, u] for u in urls]


def _imp(name: str) -> str:
    return str(IMPERSONATE / name)


PRESETS = {
    "benign-chromium": "Chromium (fresh profile) opens the URLs; browse, then CLOSE the window to stop. benign",
    "benign-curl": "system curl fetches the URLs. benign, expect CONSISTENT",
    "benign-python": "Python urllib fetches the URLs. benign, expect CONSISTENT",
    "spoof-safari-on-linux": "curl-impersonate safari180 from this Linux box: caught with NO decryption. "
                             "spoofed, expect SUSPICIOUS",
    "spoof-chrome-macos-ua": "curl-impersonate chrome146 (UA says macOS) from Linux: needs the key log. "
                             "spoofed, expect SUSPICIOUS",
    "spoof-chrome-windows-ua": "curl-impersonate chrome146 with a Windows UA from Linux: needs the key log. "
                               "spoofed, expect SUSPICIOUS",
    "spoof-domain-fronting": "curl to the first URL with the Host header of --front-host: SNI != Host. "
                             "spoofed, expect FLAGGED",
    "anomalous-mitm": "curl through a local mitmproxy (TLS interception), captured on loopback. anomalous",
    "anomalous-mitm-browser": "Chromium (fresh profile) through a local mitmproxy; browse MANY different sites "
                              "for a few minutes, then CLOSE the window. anomalous",
    "capture-only": "no client: record --iface for --seconds (e.g. your phone on a laptop hotspot). "
                    "Pass --category/--expect/--target yourself",
}


def build_plan(preset: str, urls: list[str], front_host: str = "www.wikipedia.org",
               category: Optional[str] = None, expect: Optional[str] = None,
               targets: Optional[list[str]] = None, seconds: Optional[float] = None,
               mitm_port: int = MITM_PORT) -> Plan:
    hosts = _hosts(urls)
    if preset == "benign-chromium":
        return Plan(preset, "benign", None, ["*"], interactive=True,
                    note="Chromium, fresh profile, user browsing; all traffic in scope")
    if preset == "benign-curl":
        return Plan(preset, "benign", "CONSISTENT", hosts, _curl_each("curl", urls), note="system curl")
    if preset == "benign-python":
        # -I (isolated mode) makes Python ignore SSLKEYLOGFILE, so the key log is set explicitly
        code = ("import os, ssl, sys, urllib.request\n"
                "ctx = ssl.create_default_context()\n"
                "ctx.keylog_filename = os.environ['SSLKEYLOGFILE']\n"
                "for u in sys.argv[1:]:\n"
                "    try: urllib.request.urlopen(u, timeout=20, context=ctx).read()\n"
                "    except Exception as e: print(u, e, file=sys.stderr)\n")
        return Plan(preset, "benign", "CONSISTENT", hosts, [[sys.executable, "-I", "-c", code, *urls]],
                    note="Python urllib")
    if preset == "spoof-safari-on-linux":
        return Plan(preset, "spoofed", "SUSPICIOUS", hosts, _curl_each(_imp("curl_safari180"), urls),
                    note="curl-impersonate safari180 on Linux (Safari TLS stack, Linux TCP stack)")
    if preset == "spoof-chrome-macos-ua":
        return Plan(preset, "spoofed", "SUSPICIOUS", hosts, _curl_each(_imp("curl_chrome146"), urls),
                    note="curl-impersonate chrome146 on Linux, User-Agent claims macOS")
    if preset == "spoof-chrome-windows-ua":
        return Plan(preset, "spoofed", "SUSPICIOUS", hosts,
                    _curl_each(_imp("curl_chrome146"), urls, ("-H", f"User-Agent: {WINDOWS_CHROME_UA}")),
                    note="curl-impersonate chrome146 on Linux, User-Agent claims Windows")
    if preset == "spoof-domain-fronting":
        first = urls[0]
        return Plan(preset, "spoofed", "FLAGGED", _hosts([first]),
                    _curl_each("curl", [first], ("-H", f"Host: {front_host}")),
                    note=f"SNI {_hosts([first])[0]} with Host: {front_host}")
    if preset == "anomalous-mitm":
        ca = str(Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem")
        return Plan(preset, "anomalous", None, hosts,
                    _curl_each("curl", urls, ("--proxy", f"http://127.0.0.1:{mitm_port}", "--cacert", ca)),
                    iface="lo", bpf=f"tcp port {mitm_port}", mitm=True, mitm_port=mitm_port,
                    note="curl through mitmproxy on 127.0.0.1 (client side of the interception)")
    if preset == "anomalous-mitm-browser":
        # Same loopback capture as anomalous-mitm. Chromium trusts mitmproxy's
        # CA for this run only (--ignore-certificate-errors-spki-list, see
        # chromium_command); the system trust store is not touched. Through an
        # HTTP proxy Chromium sends no DNS and no QUIC, so everything is TCP to
        # the proxy port.
        return Plan(preset, "anomalous", None, ["*"], interactive=True,
                    iface="lo", bpf=f"tcp port {mitm_port}", mitm=True, mitm_port=mitm_port,
                    note="Chromium (fresh profile) browsing through mitmproxy on 127.0.0.1 "
                         "(client side of the interception); all traffic in scope")
    if preset == "capture-only":
        if category is None or not targets or seconds is None:
            raise SystemExit("capture-only needs --category, --target (or --target '*') and --seconds")
        return Plan(preset, category, expect, targets, seconds=seconds, keylog=False,
                    note="capture-only (no client started by the script)")
    raise SystemExit(f"unknown preset {preset!r}; see --list")


def append_label(labels_path: Path, entry: dict) -> None:
    import yaml

    data = {"captures": []}
    if labels_path.is_file():
        data = yaml.safe_load(labels_path.read_text(encoding="utf-8")) or {"captures": []}
        data.setdefault("captures", [])
    data["captures"].append(entry)
    header = ("# Labeled real captures for `python -m changeling.cli evaluate-captures`.\n"
              "# Written by scripts/capture_labeled.py; edit category/expect/targets/note by hand if needed.\n")
    labels_path.write_text(header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")


def capture_problem(pcap: Path, keylog: Optional[Path]) -> Optional[str]:
    """Why this capture must not be labeled, or None. An empty key log means
    the client never did TLS through it (it ignored SSLKEYLOGFILE or never
    connected), so no flow could be attributed to the label."""
    if not pcap.is_file() or pcap.stat().st_size <= 24:          # 24 = pcap global header only
        return "the capture is empty (no packets)"
    if keylog is not None and (not keylog.is_file() or keylog.stat().st_size == 0):
        return "the key log is empty: the client wrote no TLS secrets, so no flow can be attributed to it"
    return None


def label_entry(plan: Plan, name: str, pcap: Path, keylog: Optional[Path]) -> dict:
    entry = {"name": name, "pcap": pcap.name}
    if keylog is not None:
        entry["keylog"] = keylog.name
    entry["category"] = plan.category
    if plan.expect:
        entry["expect"] = plan.expect
    entry["targets"] = plan.targets
    entry["note"] = plan.note
    return entry


# ---------------------------------------------------------------------------
# running (needs sudo for tcpdump; not covered by unit tests)
# ---------------------------------------------------------------------------

def _default_iface() -> str:
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        parts = line.split()
        if parts[1] == "00000000":
            return parts[0]
    raise SystemExit("no default route; pass --iface")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def mitm_ca_path() -> Path:
    return Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"


def spki_sha256_b64(cert_pem: Path) -> str:
    """base64(SHA-256(SubjectPublicKeyInfo)) -- the format Chromium's
    --ignore-certificate-errors-spki-list expects."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    cert = x509.load_pem_x509_certificate(Path(cert_pem).read_bytes())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(spki)
    return base64.b64encode(digest.finalize()).decode()


def chromium_command(profile: Path, keylog: Optional[Path], urls: list[str],
                     proxy_port: Optional[int] = None, trusted_spki: Optional[str] = None) -> list[str]:
    command = ["chromium", f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check"]
    if keylog is not None:
        command.append(f"--ssl-key-log-file={keylog}")
    if proxy_port is not None:
        command.append(f"--proxy-server=http://127.0.0.1:{proxy_port}")
    if trusted_spki is not None:
        # Needs --user-data-dir (set above); only certificates chaining to
        # this key are accepted despite the unknown CA.
        command.append(f"--ignore-certificate-errors-spki-list={trusted_spki}")
    return command + list(urls)


def start_mitmdump(port: int, binary: str = "mitmdump", seconds: float = 20) -> subprocess.Popen:
    """Start mitmdump and prove it is OURS that listens: the process must
    still be alive once the port answers (a port already taken by another
    service makes mitmdump exit at once -- seen on the user's machine, where
    something else held 8080), and its CA must exist for curl's --cacert."""
    proc = subprocess.Popen([binary, "--listen-host", "127.0.0.1", "-p", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + seconds
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"mitmdump exited: {proc.stderr.read().strip()[-400:]}")
        with socket.socket() as s:
            listening = s.connect_ex(("127.0.0.1", port)) == 0
        if listening and mitm_ca_path().is_file():
            return proc
        time.sleep(0.2)
    proc.terminate()
    raise SystemExit(f"mitmdump did not come up on 127.0.0.1:{port} with its CA at {mitm_ca_path()}")


class Tcpdump:
    """tcpdump under sudo, started and stopped without depending on sudo's
    terminal handling.

    sudo >= 1.9.14 runs commands in its own pseudo-terminal (`use_pty`, on by
    default) whenever one of its fds is a terminal. tcpdump's stderr then
    never reached our pipe, startup detection timed out, and the user's
    terminal was left in raw mode (seen 2026-11-04 with sudo 1.9.17). So:
    sudo gets NO terminal fds (no pty), tcpdump's stderr goes to a log file
    via a shell redirect, readiness = "listening on" in that log, and the
    real tcpdump pid comes from a pidfile (`exec` keeps the shell's pid).
    Cached sudo credentials still apply: they key on the controlling
    terminal, which the process keeps. `umask 077` makes the pcap owner-only.
    """

    def __init__(self, workdir: Path, sudo: tuple = ("sudo",), tcpdump: str = "tcpdump",
                 ready_timeout: float = 15.0):
        self.pidfile = workdir / "tcpdump.pid"
        self.log = workdir / "tcpdump.log"
        self.sudo, self.tcpdump, self.ready_timeout = tuple(sudo), tcpdump, ready_timeout
        self.proc: Optional[subprocess.Popen] = None

    def _log_text(self) -> str:
        try:
            return self.log.read_text(errors="replace").strip()
        except OSError:
            return ""

    def start(self, iface: str, pcap: Path, bpf: str, user: str) -> None:
        if self.sudo and subprocess.run([*self.sudo, "-v"]).returncode != 0:
            raise SystemExit("sudo failed; tcpdump needs root to open the interface")
        for path in (self.pidfile, self.log):      # created by us, so root's writes stay readable to us
            path.write_text("")
        script = ('umask 077; echo $$ > "$1"; exec "$2" -i "$3" -w "$4" -Z "$5" -U -s 0 $6 2> "$7"')
        self.proc = subprocess.Popen(
            [*self.sudo, "sh", "-c", script, "sh", str(self.pidfile), self.tcpdump, iface, str(pcap), user, bpf,
             str(self.log)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + self.ready_timeout
        while time.time() < deadline:
            if "listening on" in self._log_text():
                print(self._log_text().splitlines()[-1])     # already starts with "tcpdump:"
                return
            if self.proc.poll() is not None:
                raise SystemExit(f"tcpdump exited: {self._log_text() or 'no output'}")
            time.sleep(0.1)
        self.stop()
        raise SystemExit(f"tcpdump did not report 'listening on' within {self.ready_timeout:g}s: "
                         f"{self._log_text() or 'no output'}")

    def stop(self, settle: float = 0.0) -> None:
        if self.proc is None or self.proc.poll() is not None:
            return
        time.sleep(settle)                         # let the last ACK/FIN packets arrive
        pid = self.pidfile.read_text().strip() if self.pidfile.is_file() else None
        for signal in ("-INT", "-TERM", "-KILL"):
            if pid:
                subprocess.run([*self.sudo, "kill", signal, pid], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                self.proc.terminate()
            try:
                self.proc.wait(5)
                break
            except subprocess.TimeoutExpired:
                continue
        summary = [l for l in self._log_text().splitlines() if "packets" in l]
        if summary:
            print("tcpdump:", "; ".join(summary))


def run(plan: Plan, urls: list[str], out_dir: Path, iface: Optional[str]) -> int:
    for tool in ["tcpdump"] + (["mitmdump"] if plan.mitm else []) + (["chromium"] if plan.interactive else []):
        if not shutil.which(tool) and not Path(tool).exists():
            raise SystemExit(f"{tool} not found")
    if plan.commands and plan.commands[0][0].startswith(str(IMPERSONATE)) and not Path(plan.commands[0][0]).exists():
        raise SystemExit(f"curl-impersonate not found in {IMPERSONATE}")
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)                       # captures + session secrets: owner only
    name = f"{plan.preset}-{datetime.datetime.now():%Y%m%d-%H%M%S}"
    pcap = out_dir / f"{name}.pcap"
    keylog = out_dir / f"{name}.keys.log" if plan.keylog else None
    env = dict(os.environ)
    if keylog is not None:
        keylog.touch(mode=0o600)
        env["SSLKEYLOGFILE"] = str(keylog)
    iface = plan.iface or iface or _default_iface()

    mitm = start_mitmdump(plan.mitm_port) if plan.mitm else None   # first run also creates the CA

    with tempfile.TemporaryDirectory() as tmp:
        capture = Tcpdump(Path(tmp))
        try:
            capture.start(iface, pcap, plan.bpf, getpass.getuser())
            if plan.interactive:
                profile = Path(tmp) / "chromium-profile"
                print("Chromium is starting with a fresh profile. Browse, then close the window to stop.")
                subprocess.run(chromium_command(
                    profile, keylog, urls,
                    proxy_port=plan.mitm_port if plan.mitm else None,
                    trusted_spki=spki_sha256_b64(mitm_ca_path()) if plan.mitm else None), env=env)
            elif plan.seconds is not None:
                print(f"Capturing on {iface} for {plan.seconds:g}s (Ctrl+C stops early)...")
                try:
                    time.sleep(plan.seconds)
                except KeyboardInterrupt:
                    pass
            for command in plan.commands:
                print("  $", " ".join(command[:1] + [c for c in command[1:] if c.startswith("http")]))
                subprocess.run(command, env=env)
        finally:
            capture.stop(settle=1.5)
            if mitm is not None:
                mitm.terminate()
                mitm.wait(10)

    problem = capture_problem(pcap, keylog)
    if problem:
        print(f"\nNOT LABELED: {problem}\nThe files were kept for inspection: {pcap}"
              + (f", {keylog}" if keylog else ""), file=sys.stderr)
        return 1
    labels_path = out_dir / "labels.yaml"
    append_label(labels_path, label_entry(plan, name, pcap, keylog))
    print(f"\nSaved {pcap}" + (f" and {keylog.name}" if keylog else "") + f"; label appended to {labels_path}")
    print(f"Check it:     ./venv/bin/python -m changeling.cli analyze {pcap}" + (f" --keylog {keylog}" if keylog else "")
          + " --no-db")
    print(f"Score all:    ./venv/bin/python -m changeling.cli evaluate-captures {labels_path}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[1].strip(),
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("preset", nargs="?")
    parser.add_argument("--list", action="store_true", help="list presets")
    parser.add_argument("--iface", help="capture interface (default: the default-route interface)")
    parser.add_argument("--url", action="append", help="URL to fetch (repeatable; default: a few public sites)")
    parser.add_argument("--front-host", default="www.wikipedia.org", help="Host header for spoof-domain-fronting")
    parser.add_argument("--out", default=str(ROOT / "captures"), help="output folder (labels.yaml lives here)")
    parser.add_argument("--seconds", type=float, help="capture-only: how long to record")
    parser.add_argument("--category", choices=["benign", "spoofed", "anomalous", "unknown"], help="capture-only")
    parser.add_argument("--expect", choices=["CONSISTENT", "UNCERTAIN", "SUSPICIOUS", "FLAGGED"], help="capture-only")
    parser.add_argument("--target", action="append", help="capture-only: hostname in scope (repeatable, '*' = all)")
    args = parser.parse_args(argv)
    if args.list or not args.preset:
        for preset, text in PRESETS.items():
            print(f"  {preset:26} {text}")
        return 0
    urls = args.url or DEFAULT_URLS
    plan = build_plan(args.preset, urls, args.front_host, args.category, args.expect, args.target, args.seconds,
                      mitm_port=free_port())
    return run(plan, urls, Path(args.out), args.iface)


if __name__ == "__main__":
    sys.exit(main())
