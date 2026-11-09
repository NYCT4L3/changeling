"""Guards that keep the package runnable on Windows and on other Linux
distributions. They are scans and small unit tests run on Linux: they prove
the code avoids known Unix-only constructs, not that it works on Windows --
that still needs a run on a real Windows machine.
"""

import ast
import os
from pathlib import Path

import pytest

from changeling.config_manager import config_loader
from changeling.gui import server

PACKAGE = Path(__file__).resolve().parents[1] / "changeling"

UNIX_ONLY_MODULES = {"pwd", "grp", "fcntl", "termios", "resource", "syslog"}
UNIX_ONLY_OS_FUNCTIONS = {"fork", "getuid", "geteuid", "getgid", "setsid", "killpg", "mkfifo", "chown", "uname"}
UNIX_ONLY_SIGNALS = {"SIGKILL", "SIGHUP", "SIGUSR1", "SIGUSR2", "SIGQUIT", "SIGALRM"}
TEXT_IO_METHODS = {"read_text", "write_text"}


def _trees():
    for path in sorted(PACKAGE.rglob("*.py")):
        yield path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _where(path, node):
    return f"{path.relative_to(PACKAGE.parent)}:{node.lineno}"


def test_package_has_no_unix_only_constructs():
    problems = []
    for path, tree in _trees():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                names = {(node.module or "").split(".")[0]}
            else:
                names = set()
            if names & UNIX_ONLY_MODULES:
                problems.append(f"{_where(path, node)} imports {sorted(names & UNIX_ONLY_MODULES)}")
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.value.id == "os" and node.attr in UNIX_ONLY_OS_FUNCTIONS:
                    problems.append(f"{_where(path, node)} uses os.{node.attr}")
                if node.value.id == "signal" and node.attr in UNIX_ONLY_SIGNALS:
                    problems.append(f"{_where(path, node)} uses signal.{node.attr}")
            if isinstance(node, ast.keyword) and node.arg == "shell" and getattr(node.value, "value", None) is True:
                problems.append(f"{path.relative_to(PACKAGE.parent)} runs a command through the shell")
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                # A bare "sudo" string is an argv element; advice text such as
                # "sudo pacman -S ..." shown to the user is fine.
                if node.value == "sudo" or node.value.startswith(("/tmp/", "/dev/null", "/var/", "/proc/")):
                    problems.append(f"{_where(path, node)} hard-codes {node.value!r}")
    assert problems == []


def _is_text_open(call: ast.Call) -> bool:
    func = call.func
    name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
    if name in TEXT_IO_METHODS:
        return True
    if name != "open" or (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                           and func.value.id in {"os", "webbrowser", "tarfile", "gzip", "zipfile"}):
        return False
    if isinstance(func, ast.Attribute) and not _looks_like_a_path(func.value):
        return False          # some object's own .open() (e.g. an AEAD key), not a file
    mode_position = 1 if isinstance(func, ast.Name) else 0
    mode = next((kw.value for kw in call.keywords if kw.arg == "mode"), None)
    if mode is None and len(call.args) > mode_position:
        mode = call.args[mode_position]
    return not (isinstance(mode, ast.Constant) and isinstance(mode.value, str) and "b" in mode.value)


def _looks_like_a_path(node) -> bool:
    text = ast.unparse(node).lower()
    return any(word in text for word in ("path", "file", "log", "target", "dest", "out"))


def test_text_files_are_opened_with_explicit_utf8():
    """Windows' default text encoding is a legacy code page (cp1252), so any
    text file opened without `encoding=` would be written differently there
    and non-ASCII host names or paths could fail to round-trip."""
    problems = []
    for path, tree in _trees():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _is_text_open(node):
                if not any(kw.arg == "encoding" for kw in node.keywords):
                    problems.append(_where(path, node))
    assert problems == []


class _SignalModuleWithout:
    """A platform where the handler cannot be installed."""

    SIGTERM = 15

    def __init__(self, error):
        self.error = error

    def signal(self, *args):
        raise self.error


@pytest.mark.parametrize("error", [ValueError("signal only works in main thread"), AttributeError("no SIGTERM"),
                                   OSError("not supported")])
def test_sigterm_handler_registration_survives_a_platform_without_it(error):
    assert server.install_shutdown_handler(lambda: None, signal_module=_SignalModuleWithout(error)) is False


def test_sigterm_handler_runs_the_shutdown_callback():
    calls = []

    class Recorder:
        SIGTERM = 15

        def signal(self, number, handler):
            self.handler = handler

    recorder = Recorder()
    assert server.install_shutdown_handler(lambda: calls.append("stopped"), signal_module=recorder) is True
    with pytest.raises(SystemExit):
        recorder.handler(15, None)
    assert calls == ["stopped"]


def _config(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_bytes((PACKAGE / "config" / "config.yaml").read_bytes())
    return path


def test_config_save_uses_a_unique_temp_file(tmp_path, monkeypatch):
    """Two saves at once (two browser tabs) must not write through the same
    temporary file, or one could publish the other's half-written content."""
    path = _config(tmp_path)
    seen = []
    real_replace = os.replace

    def recording_replace(source, target):
        seen.append(Path(source))
        assert Path(source).parent == path.parent      # same folder -> same filesystem -> atomic
        real_replace(source, target)

    monkeypatch.setattr(config_loader.os, "replace", recording_replace)
    config_loader.update_configuration_file(path, {"flagged_min_score": 45})
    config_loader.update_configuration_file(path, {"flagged_min_score": 50})
    assert len(seen) == 2 and seen[0] != seen[1]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.yaml"]


def test_config_save_leaves_no_temp_file_behind_when_publishing_fails(tmp_path, monkeypatch):
    path = _config(tmp_path)
    before = path.read_bytes()

    def failing_replace(source, target):
        raise PermissionError("file is open in another program")

    monkeypatch.setattr(config_loader.os, "replace", failing_replace)
    with pytest.raises(OSError):
        config_loader.update_configuration_file(path, {"flagged_min_score": 45})
    assert path.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.yaml"]


def test_low_level_opens_ask_for_binary_mode():
    """`os.open` on Windows opens in text mode unless O_BINARY is given, and
    would then turn every newline of an uploaded key log into CR LF."""
    problems = []
    for path, tree in _trees():
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "open"
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "os"):
                if "O_BINARY" not in ast.unparse(node):
                    problems.append(_where(path, node))
    assert problems == []
