"""`changeling setup`: what works on this machine, and what to do about the rest.

Read-only. It checks and reports; it never installs anything, never changes
permissions and never asks for a password. Capture permission is granted once
by the operating system's own Wireshark step (the `wireshark` group on Linux,
the Npcap installer on Windows); this command only tells the user whether
that step has been done, with the exact lines to fix it.

Three kinds of line:
  [ok]  works
  [!!]  a feature of this tool that will not work until the fix lines are done
  [--]  an optional extra that is absent (nothing is wrong)

Analysing capture files needs only Python and the installed package, so the
command's exit status is 0 whenever it can run at all. Live capture and the
local LLM are reported but never fail the command (`check-capture` keeps its
own exit codes for scripts that need one).

The only network access is one GET to the local Ollama server's /api/tags
with a 2-second timeout.
"""

from __future__ import annotations

import datetime
import json
import os
import platform
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from changeling import __version__, paths

OLLAMA_PROBE_TIMEOUT_SECONDS = 2.0

MARKS = {True: "[ok]", False: "[!!]", None: "[--]"}


@dataclass(frozen=True)
class Line:
    label: str
    ok: Optional[bool]          # None = optional feature absent
    detail: str
    fixes: tuple = ()


def zstd_is_available() -> bool:
    try:
        from compression import zstd  # noqa: F401  (standard library from Python 3.14)
    except ImportError:
        return False
    return True


# Same number as consistency.ROOT_LIST_WINDOW_DAYS: past it, a chain failure
# on a capture taken today is no longer judged.
ROOT_LIST_STALE_DAYS = 365


def root_store_here():
    from changeling.fingerprinting import root_store

    return root_store.load()


def root_store_line(load: Optional[Callable] = None, today: Optional[datetime.date] = None) -> "Line":
    """The trusted root list the certificate chain check uses: its version
    and size; a warning once it is over a year old (new captures' chain
    failures stop being judged) or when it is missing. Never an error: the
    chain check is then simply not judged and everything else works."""
    try:
        store = (load or root_store_here)()
    except Exception as error:
        store, problem = None, f" ({error})"
    else:
        problem = ""
    upgrade = ("pip install --upgrade certifi   (pipx: pipx upgrade changeling, or "
               "pipx runpip changeling install --upgrade certifi)",)
    if store is None:
        return Line("Root store", None, f"certifi is not available{problem}: certificate chain check not judged",
                    ("pip install certifi",))
    count = len(store)
    described = f"certifi {store.version}, {count} trusted root{'' if count == 1 else 's'}"
    if store.date is None:
        return Line("Root store", None, f"{described}, but its date cannot be read from the version: "
                                        "certificate chain failures are not judged")
    age = ((today or datetime.date.today()) - store.date).days
    if age > ROOT_LIST_STALE_DAYS:
        return Line("Root store", None, f"{described}; the list is more than a year old, so chain failures in "
                                        "captures taken now are not judged", ("upgrade certifi: " + upgrade[0],))
    return Line("Root store", True, f"{described} (certificate chain check)")


def capture_readiness_here():
    from changeling.capture import live

    return live.capture_readiness(None, live.dumpcap_command())


def _can_be_written(folder: Path) -> bool:
    """Whether `folder` exists and is writable, or could be created: its
    nearest existing ancestor is a writable folder. Read-only (nothing is
    created); the operating system's own answer via os.access."""
    probe = folder
    while not probe.exists():
        if probe.parent == probe:
            return False
        probe = probe.parent
    return probe.is_dir() and os.access(probe, os.W_OK | os.X_OK)


def ollama_status(host: str, model: str, timeout: float = OLLAMA_PROBE_TIMEOUT_SECONDS) -> tuple:
    """(ok, detail) for the local LLM. ok is True when the server answers and
    the model is pulled, otherwise None: the LLM only writes explanations and
    is optional, so its absence is never an error."""
    try:
        from changeling.explanation.llm_explainer import open_url

        with open_url(f"{host}/api/tags", timeout=timeout) as response:
            listing = json.loads(response.read().decode("utf-8"))
        names = {entry.get("name") for entry in listing.get("models", []) if isinstance(entry, dict)}
    except (urllib.error.URLError, OSError, ValueError, AttributeError):
        return None, f"not reachable at {host} (optional: only --llm needs it)"
    if model in names or f"{model}:latest" in names:
        return True, f"running at {host}, model {model} pulled"
    return None, f"running at {host}, but model {model} is not pulled (ollama pull {model})"


def ollama_here() -> tuple:
    from changeling.explanation.llm_explainer import DEFAULT_MODEL, ollama_host

    return ollama_status(ollama_host(), DEFAULT_MODEL)


def collect(probe_ollama: Optional[Callable] = None, readiness: Optional[Callable] = None,
            zstd_available: Optional[bool] = None, roots: Optional[Callable] = None,
            today: Optional[datetime.date] = None) -> list:
    """Every line of the report, in display order. The probes are injectable
    so the report is testable without dumpcap or Ollama; a probe that raises
    becomes a line, never a crash."""
    lines = [
        Line("Python", True, f"{platform.python_version()} ({platform.system()})"),
        Line("changeling", True, f"version {__version__}"),
    ]

    dirs = paths.dirs()
    if _can_be_written(Path(dirs.data)):
        lines.append(Line("Data folder", True, f"{dirs.data} (results database, live captures)"))
    else:
        lines.append(Line("Data folder", False, f"{dirs.data} cannot be created or written",
                          (f"Set {paths.HOME_VARIABLE} to a folder you can write to, or fix that folder's permissions.",)))
    config = paths.config_file()
    if config.is_file():
        lines.append(Line("Config file", True, str(config)))
    elif paths.uses_checkout_config():
        lines.append(Line("Config file", True, f"{paths.PACKAGED_CONFIG} (the shipped defaults; Settings you save "
                                               f"go to {config})"))
    else:
        lines.append(Line("Config file", True, f"{config} (created on first use)"))

    has_zstd = zstd_is_available() if zstd_available is None else zstd_available
    lines.append(Line("zstd certificates", True if has_zstd else None,
                      "readable" if has_zstd else
                      "zstd-compressed TLS 1.3 certificates are skipped on Python older than 3.14 "
                      "(zlib and brotli ones are read)"))
    lines.append(root_store_line(roots, today))

    try:
        ready = (readiness or capture_readiness_here)()
        if ready.ok:
            lines.append(Line("Live capture", True, ready.detail))
        else:
            lines.append(Line("Live capture", False, f"{ready.problem}: {ready.detail}", tuple(ready.fix_lines)))
    except Exception as exc:  # the report must always finish
        lines.append(Line("Live capture", False, f"could not be checked: {exc}"))

    try:
        ok, detail = (probe_ollama or ollama_here)()
    except Exception as exc:
        ok, detail = None, f"could not be checked: {exc}"
    lines.append(Line("Local LLM (Ollama)", ok, detail))
    return lines


def render(lines) -> str:
    width = max(len(line.label) for line in lines)
    out = []
    for line in lines:
        out.append(f"{MARKS[line.ok]} {line.label.ljust(width)}  {line.detail}")
        for fix in line.fixes:
            out.append(f"       {' ' * width}  -> {fix}")
    return "\n".join(out)
