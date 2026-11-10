"""
Live capture in rolling windows (M5) -- capture plumbing, like traffic_capture.

Wireshark's `dumpcap` writes a ring buffer (`-b duration:W`): one file per
window. Each closed file triggers a PREVIEW pass over the files of the last N
minutes through the unchanged run_pipeline, which stores nothing. At Stop the
files are merged into one capture.pcap and the caller runs its ordinary
analyze path on it, so the stored verdicts are exactly `analyze`'s on the
same file. Live mode only changes WHICH packets reach the pipeline; rules,
scoring and pipeline.py are untouched, and detection/* never imports this.

Permission is the OS's one-time Wireshark step (the `wireshark` group with a
capability-enabled dumpcap on Linux, Npcap on Windows). This module only
CHECKS readiness and prints the fix -- it never runs sudo or changes the
system.

Portability: no POSIX-only call without a Windows branch. dumpcap is stopped
with SIGINT on POSIX and CTRL_BREAK_EVENT (process started in a new process
group) on Windows; argv is always a list, never a shell string, because the
interface and the filter are user input.
"""

import os
import platform
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, Sequence

from scapy.utils import PcapWriter

from changeling.capture.flow_manager import create_flows
from changeling.capture.traffic_capture import prepare_packets, read_packets_with_problem
from changeling.detection.scoring import DEFAULT_SCORING
from changeling.fingerprinting.bundle import build_flow_fingerprints
from changeling.fingerprinting.tls_decrypt import KeyLog, load_keylog
from changeling.pipeline import run_pipeline


# A live capture stops (and is analyzed) once its ring files reach this size: the same
# limit the GUI puts on an uploaded capture, since the final run loads it all into memory.
MAX_CAPTURE_BYTES = 256 * 1024 * 1024


class LiveCaptureError(RuntimeError):
    """dumpcap could not start (bad filter, interface gone, no permission)."""


@dataclass(frozen=True)
class Interface:
    name: str           # what gets passed to -i (\\Device\\NPF_{GUID} on Windows)
    description: str    # what the user sees ("" when dumpcap prints none)


# Where Linux packages put dumpcap. Used only to tell "installed but not runnable by you yet"
# (root:wireshark 0750 before you join the group and log in again) from "not installed".
DUMPCAP_INSTALL_PATHS = ("/usr/bin/dumpcap", "/usr/sbin/dumpcap", "/usr/local/bin/dumpcap")


def dumpcap_installed_but_locked() -> Optional[str]:
    """The path of a dumpcap that exists but this user can't execute, or None."""
    for candidate in DUMPCAP_INSTALL_PATHS:
        path = Path(candidate)
        if path.is_file() and not os.access(path, os.X_OK):
            return str(path)
    return None


def find_dumpcap() -> Optional[Path]:
    """dumpcap on PATH, else (Windows) the default Wireshark install folder."""
    found = shutil.which("dumpcap")
    if found:
        return Path(found)
    if platform.system() == "Windows":
        candidate = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Wireshark" / "dumpcap.exe"
        if candidate.exists():
            return candidate
    return None


_IFACE_LINE = re.compile(r"^\d+\. (\S+)(?: \((.*)\))?$")


def parse_interfaces(text: str) -> list[Interface]:
    """Parse `dumpcap -D` (`N. name (description)`). The greedy description
    group keeps nested parentheses ("Intel(R) Wi-Fi 6 AX201 160MHz")."""
    out = []
    for line in text.splitlines():
        match = _IFACE_LINE.match(line.strip())
        if match:
            out.append(Interface(match.group(1), match.group(2) or ""))
    return out


def read_os_release() -> dict:
    """/etc/os-release as a dict ({} when absent, e.g. on Windows)."""
    result = {}
    try:
        text = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition("=")
            result[key.strip()] = value.strip().strip('"').strip("'")
    return result


def _linux_family(os_release: dict) -> str:
    ids = {os_release.get("ID", "").lower(), *os_release.get("ID_LIKE", "").lower().split()}
    if ids & {"debian", "ubuntu"}:
        return "debian"
    if ids & {"fedora", "rhel", "centos"}:
        return "fedora"
    if ids & {"arch"}:
        return "arch"
    if ids & {"opensuse", "suse", "opensuse-tumbleweed", "opensuse-leap"}:
        return "suse"
    return "other"


_LINUX_PACKAGE = {
    "debian": "sudo apt install tshark   (it installs dumpcap; answer Yes to \"non-superusers capture\")",
    "fedora": "sudo dnf install wireshark-cli",
    "arch": "sudo pacman -S wireshark-cli",
    "suse": "sudo zypper install wireshark",
    "other": "install your distribution's Wireshark command-line package (often wireshark-cli or tshark)",
}

_LINUX_GROUP = [
    "sudo usermod -aG wireshark $USER",
    "log out and back in (group membership is read at login)",
]


def fix_lines_for(problem: str, system: str, os_release: dict) -> list[str]:
    """What the user must do, for this problem on this OS. Pure (tested
    without each OS). problem ∈ dumpcap_missing / no_interfaces /
    no_permission / bad_interface / probe_failed.

    probe_failed is every failure dumpcap did not describe as a permission or
    a missing-device problem ("That device is not up", a busy adapter): the
    permission steps would send the user the wrong way, so the advice is the
    interface, with dumpcap's own message shown beside it."""
    if problem == "bad_interface":
        return ["pick an interface from the list (it may have gone down or been renamed)"]
    if problem == "probe_failed":
        return ["read dumpcap's message above: bring that interface up, or pick another one",
                "if the message is about permission, run `changeling check-capture` for your system's steps"]
    if system == "Windows":
        if problem == "dumpcap_missing":
            return ["install Wireshark from https://www.wireshark.org/download.html (it includes Npcap)",
                    "restart this program"]
        return ["re-run the Npcap installer (or Wireshark's) and untick "
                "\"Restrict Npcap driver's access to Administrators only\"",
                "restart this program"]
    if system == "Linux":
        family = _linux_family(os_release)
        if problem == "dumpcap_missing":
            return [_LINUX_PACKAGE[family], *_LINUX_GROUP]
        if family == "debian":
            return ["sudo dpkg-reconfigure wireshark-common   (answer Yes)", *_LINUX_GROUP]
        return ["make sure dumpcap may capture: " + _LINUX_PACKAGE[family], *_LINUX_GROUP]
    return ["install Wireshark (it provides dumpcap) and give your user permission to capture, "
            "as Wireshark's documentation describes for your system"]


def horizon_files(files: list[tuple[Path, float]], horizon_s: float, now_ts: float) -> list[Path]:
    """The ring files whose window overlaps [now - horizon, now]. Input is
    (path, mtime) oldest first; a file's mtime is the END of its window
    (plan ruling R1: portable, and dumpcap's name stamp is local time)."""
    cutoff = now_ts - horizon_s
    return [path for path, mtime in files if mtime >= cutoff]


_RING_NAME = re.compile(r"^live_(\d{5})_\d{14}\.pcapng$")


def ring_files(out_dir: Path) -> list[Path]:
    """dumpcap's ring files in out_dir, sorted by its sequence number."""
    found = []
    for path in Path(out_dir).iterdir():
        match = _RING_NAME.match(path.name)
        if match:
            found.append((int(match.group(1)), path))
    return [path for _, path in sorted(found)]


def load_packets(paths: list[Path]) -> tuple[list, list[str]]:
    """Raw packets of every file, joined in order, plus one warning per file
    that was truncated or unreadable (the readable prefix is kept).
    Defragmentation is left to the caller (prepare_packets / load_pcap)."""
    packets: list = []
    warnings: list[str] = []
    for path in paths:
        got, problem = read_packets_with_problem(str(path))
        packets.extend(got)
        if problem:
            warnings.append(f"{Path(path).name}: {problem}")
    return packets, warnings


# ---------------------------------------------------------------- readiness

@dataclass
class Readiness:
    ok: bool
    problem: Optional[str]          # dumpcap_missing / no_interfaces / no_permission / bad_interface / probe_failed
    detail: str
    fix_lines: list[str] = field(default_factory=list)
    platform: str = ""


_PERMISSION_WORDS = ("permission", "operation not permitted", "access is denied")
_BAD_IFACE_WORDS = ("no such device", "there is no device", "no such interface")


# dumpcap writes UTF-8 on every OS (interface descriptions on Windows are often
# non-ASCII); the locale's encoding, which `text=True` would use, is a legacy
# code page there. A byte that still does not decode is shown as U+FFFD.
_TEXT = {"encoding": "utf-8", "errors": "replace"}


def _classify_dumpcap_error(text: str) -> str:
    low = text.lower()
    if any(word in low for word in _PERMISSION_WORDS):
        return "no_permission"
    if any(word in low for word in _BAD_IFACE_WORDS):
        return "bad_interface"
    return "probe_failed"


def _tail(text: str, lines: int = 5) -> str:
    return "\n".join(line for line in text.strip().splitlines()[-lines:])


def dumpcap_command() -> Optional[list[str]]:
    """The argv prefix that runs dumpcap here ([path]), or None when missing.
    The one place the CLI and the GUI get dumpcap from (tests swap it for the fake)."""
    found = find_dumpcap()
    return [str(found)] if found else None


def _dumpcap_prefix(dumpcap: Optional[Sequence[str]]) -> Optional[list[str]]:
    return list(dumpcap) if dumpcap is not None else dumpcap_command()


def list_interfaces(dumpcap: Optional[Sequence[str]] = None) -> list[Interface]:
    """`dumpcap -D`, parsed; [] when dumpcap is missing or fails."""
    prefix = _dumpcap_prefix(dumpcap)
    if not prefix:
        return []
    try:
        done = subprocess.run([*prefix, "-D"], capture_output=True, timeout=10, **_TEXT)
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_interfaces(done.stdout) if done.returncode == 0 else []


def capture_readiness(iface: Optional[str] = None, dumpcap: Optional[Sequence[str]] = None) -> Readiness:
    """Can dumpcap capture here? Checks, never fixes (no sudo, no setcap).

    1. no dumpcap → dumpcap_missing
    2. `dumpcap -D` fails or lists nothing → no_interfaces
    3. an iface that `-D` doesn't list → bad_interface
    4. a 1-second probe capture on iface (the first listed one when None,
       because listing interfaces works without capture permission on Linux):
       permission text → no_permission, no-such-device text → bad_interface,
       any other failure → probe_failed (detail carries dumpcap's message;
       the fix lines point at the interface, not at permissions)."""
    system = platform.system()
    os_release = read_os_release() if system == "Linux" else {}

    def fail(problem: str, detail: str) -> Readiness:
        fix_problem = "no_permission" if problem == "no_interfaces" else problem
        return Readiness(False, problem, detail, fix_lines_for(fix_problem, system, os_release), system)

    prefix = _dumpcap_prefix(dumpcap)
    if not prefix:
        locked = dumpcap_installed_but_locked() if system != "Windows" else None
        if locked:
            return fail("no_permission", f"{locked} is installed but your user can't run it yet "
                                         "(not in the wireshark group, or not logged in again since joining).")
        return fail("dumpcap_missing", "Wireshark's dumpcap was not found.")
    interfaces = list_interfaces(prefix)
    if not interfaces:
        return fail("no_interfaces", "dumpcap lists no capture interfaces (usually: no capture permission).")
    names = [i.name for i in interfaces]
    if iface is not None and iface not in names:
        return fail("bad_interface", f"dumpcap doesn't list an interface named {iface!r}.")
    probe_iface = iface if iface is not None else names[0]
    with tempfile.TemporaryDirectory(prefix="cfd-probe-") as tmp:
        try:
            done = subprocess.run([*prefix, "-i", probe_iface, "-a", "duration:1", "-q",
                                   "-w", str(Path(tmp) / "probe.pcapng")],
                                  capture_output=True, timeout=10, **_TEXT)
        except (OSError, subprocess.SubprocessError) as exc:
            return fail("probe_failed", f"dumpcap probe failed: {exc}")
    if done.returncode != 0:
        message = _tail(done.stderr) or f"dumpcap exited with code {done.returncode}"
        return fail(_classify_dumpcap_error(done.stderr), message)
    return Readiness(True, None, f"Ready to capture on {probe_iface}.", [], system)


# ---------------------------------------------------------------- the capture process

_WINDOWS = os.name == "nt"


class LiveCapture:
    """One dumpcap ring-buffer capture into out_dir (live_NNNNN_<stamp>.pcapng,
    one file per window; dumpcap's stderr in out_dir/dumpcap.log).

    dumpcap is the argv prefix: [str(find_dumpcap())] in production,
    [sys.executable, fake_dumpcap.py] in tests."""

    START_TIMEOUT_S = 3.0

    def __init__(self, dumpcap: Sequence[str], iface: str, out_dir: Path, window_s: int = 30,
                 max_minutes: int = 60, capture_filter: str = "tcp or udp"):
        self.dumpcap = list(dumpcap)
        self.iface = iface
        self.out_dir = Path(out_dir)
        self.window_s = int(window_s)
        self.max_minutes = int(max_minutes)
        self.capture_filter = capture_filter
        self.log_path = self.out_dir / "dumpcap.log"
        self._proc: Optional[subprocess.Popen] = None

    def argv(self) -> list[str]:
        return [*self.dumpcap, "-i", self.iface, "-f", self.capture_filter,
                "-b", f"duration:{self.window_s}", "-a", f"duration:{self.max_minutes * 60}",
                "-w", str(self.out_dir / "live.pcapng"), "-q"]

    def start(self) -> None:
        """Start dumpcap and wait until the capture is really open: dumpcap
        prints "Capturing on" BEFORE it opens the interface and compiles the
        filter, and creates its first ring file only after both succeed. So
        success = the first ring file exists. If dumpcap exits first, raises
        LiveCaptureError with its own message (bad filter, vanished interface,
        permission). After START_TIMEOUT_S with neither, the capture is taken
        as started (the loop reports a later exit as an error)."""
        _make_private_dir(self.out_dir)
        kwargs = {}
        if _WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        with _open_private(self.log_path) as log:
            self._proc = subprocess.Popen(self.argv(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                          stderr=log, **kwargs)
        deadline = time.monotonic() + self.START_TIMEOUT_S
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                break
            if ring_files(self.out_dir):
                return
            time.sleep(0.05)
        if self._proc.poll() is not None:
            raise LiveCaptureError(_tail(self.error_text()) or f"dumpcap exited with code {self._proc.returncode}")

    @property
    def alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @property
    def returncode(self) -> Optional[int]:
        return None if self._proc is None else self._proc.poll()

    def error_text(self) -> str:
        """The tail of dumpcap.log."""
        try:
            data = self.log_path.read_bytes()[-4000:]
        except OSError:
            return ""
        return data.decode("utf-8", errors="replace")

    def closed_files(self) -> list[Path]:
        """Ring files dumpcap has finished: all but the newest while it runs,
        all of them once it has exited."""
        files = ring_files(self.out_dir)
        return files if not self.alive else files[:-1]

    def stop(self, timeout: float = 5.0) -> None:
        """Close dumpcap cleanly (it finishes the current file): SIGINT on
        POSIX, CTRL_BREAK_EVENT on Windows; then terminate, then kill."""
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return
        try:
            proc.send_signal(signal.CTRL_BREAK_EVENT if _WINDOWS else signal.SIGINT)
            proc.wait(timeout)
            return
        except (subprocess.TimeoutExpired, OSError, ValueError):
            pass
        try:
            proc.terminate()
            proc.wait(2)
        except (subprocess.TimeoutExpired, OSError):
            proc.kill()
            proc.wait()


# ---------------------------------------------------------------- the live session loop

@dataclass
class LiveStats:
    elapsed_s: float
    packets: int                    # packets in the closed windows seen so far
    windows: int                    # closed ring files at the last pass
    last_pass_at: Optional[str]     # UTC ISO, "…Z"
    keylog_warning: Optional[str]
    out_dir: str
    warnings: list[str] = field(default_factory=list)


@dataclass
class LiveResult:
    merged_path: Optional[Path]     # out_dir/capture.pcap: every ring file, merged, sorted by time
    packets: int
    windows: int
    error: Optional[str]            # dumpcap's message when it exited on its own with an error
    keylog_warning: Optional[str]
    warnings: list[str] = field(default_factory=list)


def read_keylog_safely(path: Optional[str]) -> tuple[Optional[KeyLog], Optional[str]]:
    """(key log, warning). A missing, unreadable or secret-free file gives no
    key log and a warning; the capture goes on without decryption."""
    if not path:
        return None, None
    path = os.path.expanduser(path)       # "~/sslkeys.log", as the dashboard's placeholder suggests
    try:
        keylog = load_keylog(path)
    except OSError as exc:
        return None, f"can't read {path}: {exc.strerror or exc}"
    if not len(keylog):
        return None, f"no TLS secrets found in {path} (yet)"
    return keylog, None


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_live_session(capture: LiveCapture, *, horizon_s: float, keylog_path: Optional[str],
                     on_preview: Callable, should_stop: Callable[[], bool], scoring=DEFAULT_SCORING,
                     poll_s: float = 1.0, clock: Callable[[], float] = time.time,
                     max_bytes: int = MAX_CAPTURE_BYTES, on_status: Optional[Callable] = None) -> LiveResult:
    """Drive a STARTED LiveCapture until should_stop() or dumpcap exits (its
    -a duration is the max-duration stop).

    Each time the set of closed ring files grows, one preview pass runs on the
    files of the last horizon_s seconds through the unchanged run_pipeline,
    with no DB, audit log or report, and on_preview(out, bundles, stats) gets
    the result. Passes are synchronous, so a slow pass is never queued: the
    next one simply sees whatever closed since (the newest files). A pass
    that fails is a warning, and on_status(stats) (when given) gets the status
    with that warning at once, so it is visible before the capture ends.

    At the end dumpcap is stopped and every ring file is merged into
    out_dir/capture.pcap (raw packets sorted by time; load_pcap re-assembles
    fragments). Reaching max_bytes of ring files stops the capture like Stop,
    with a warning. The caller runs its ordinary analyze path on that file
    (plan ruling R2), so the stored verdicts are analyze's by construction."""
    started = clock()
    out_dir = capture.out_dir
    seen = 0
    counts: dict[Path, int] = {}
    keylog_warning: Optional[str] = None
    last_pass: Optional[str] = None
    warnings: list[str] = []

    while not should_stop() and capture.alive:
        size = sum(p.stat().st_size for p in ring_files(out_dir) if p.exists())
        if size >= max_bytes:
            warnings.append(f"size limit reached ({size // (1024 * 1024)} MB of {max_bytes // (1024 * 1024)} MB): "
                            "capture stopped; everything captured is analyzed")
            break
        closed = capture.closed_files()
        if len(closed) > seen:
            seen = len(closed)
            try:   # a preview is display only: its failure must never cost the capture or the final run
                files = horizon_files([(p, p.stat().st_mtime) for p in closed], horizon_s, clock())
                raw = []
                for path in files:
                    got, file_warnings = load_packets([path])
                    raw.extend(got)
                    counts[path] = len(got)
                    warnings.extend(w for w in file_warnings if w not in warnings)
                keylog, keylog_warning = read_keylog_safely(keylog_path)
                bundles = build_flow_fingerprints(create_flows(prepare_packets(raw)).values(), keylog)
                out = run_pipeline(bundles, scoring=scoring, keylog_used=keylog is not None)
                last_pass = _utc_now_iso()
                stats = LiveStats(elapsed_s=round(clock() - started, 1), packets=sum(counts.values()), windows=seen,
                                  last_pass_at=last_pass, keylog_warning=keylog_warning,
                                  out_dir=str(out_dir), warnings=list(warnings))
                on_preview(out, bundles, stats)
            except Exception as exc:  # noqa: BLE001 - recorded, shown in the status, capture goes on
                message = f"preview of window {seen} failed: {type(exc).__name__}: {exc}"
                if message not in warnings:
                    warnings.append(message)
                if on_status is not None:
                    on_status(LiveStats(elapsed_s=round(clock() - started, 1), packets=sum(counts.values()),
                                        windows=seen, last_pass_at=last_pass, keylog_warning=keylog_warning,
                                        out_dir=str(out_dir), warnings=list(warnings)))
            continue
        time.sleep(poll_s)

    died = not capture.alive and capture.returncode not in (None, 0)
    capture.stop()
    error = (_tail(capture.error_text()) or f"dumpcap exited with code {capture.returncode}") if died else None
    all_files = ring_files(out_dir)
    merged = out_dir / "capture.pcap"
    total = _merge_ring_files(all_files, merged, warnings)
    if keylog_path:
        # The state NOW, which is what the final analysis will read: keys
        # often arrive after the last preview (the browser was started late).
        keylog_warning = read_keylog_safely(keylog_path)[1]
    return LiveResult(merged_path=merged, packets=total, windows=len(all_files), error=error,
                      keylog_warning=keylog_warning, warnings=warnings)


def _make_private_dir(path: Path) -> None:
    """Create a capture folder that only its owner can enter (mode 700 on
    POSIX; Windows ignores the mode and the per-user folder's ACL applies).
    Every folder created on the way gets the same mode. A folder that already
    exists keeps its permissions: it is the caller's or the user's choice."""
    missing = []
    probe = Path(path)
    while not probe.exists():
        missing.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent
    for folder in reversed(missing):
        folder.mkdir(mode=0o700, exist_ok=True)


def _open_private(path: Path):
    """Open `path` for binary writing, truncated, readable by its owner only
    (mode 600 on POSIX, whatever the umask): a live capture is the user's own
    traffic, and dumpcap's ring files are 600 already. An existing file is
    re-moded too, since its content is replaced by a capture."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    if not _WINDOWS:
        os.fchmod(fd, 0o600)
    return os.fdopen(fd, "wb")


def _merge_ring_files(files: list[Path], merged: Path, warnings: list[str]) -> int:
    """Stream every ring file, in dumpcap's sequence order (= capture order, so
    no sort is needed), into one pcap; one file in memory at a time. A
    truncated file contributes its readable prefix and a warning. Nothing
    captured → an empty but valid pcap. The merged file is owner-only, like
    the ring files it copies. Returns the packet count."""
    _open_private(merged).close()       # PcapWriter then truncates it and keeps the mode
    total = 0
    writer = None
    try:
        for path in files:
            packets, problem = read_packets_with_problem(str(path))
            if problem:
                message = f"{path.name}: {problem}"
                if message not in warnings:
                    warnings.append(message)
            if packets and writer is None:
                writer = PcapWriter(str(merged), sync=False)
            for packet in packets:
                writer.write(packet)
            total += len(packets)
    finally:
        if writer is not None:
            writer.close()
    if writer is None:
        merged.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    return total
