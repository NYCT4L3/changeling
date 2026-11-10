"""Where the application keeps its data and its configuration.

This is the ONE place that decides a default location. No other module
hard-codes `data/`, `config/` or the project root; they ask here. An explicit
command-line flag (`--db`, `--config`, `--out-dir`, `--workdir`) always wins
over anything this module returns.

Three situations, checked in this order:

1. `CHANGELING_HOME` is set. Everything lives under it:
   `<home>/data` and `<home>/config.yaml`. This is the override for unusual
   setups (a read-only home, a USB stick), and what the tests use so they can
   never touch real data.
2. Source checkout: the package folder sits next to this project's
   `pyproject.toml`. The project's own `data/`, `out/gui` and
   `changeling/config/config.yaml` are used, exactly as before the tool was
   installable. A `pyproject.toml` belonging to some other project does not
   count (the file must name this distribution).
3. Installed (pipx, pip). Per-user folders:
   - Linux and other POSIX: `$XDG_DATA_HOME/changeling` (default
     `~/.local/share/changeling`) and `$XDG_CONFIG_HOME/changeling/config.yaml`
     (default `~/.config/...`). A relative XDG value is invalid by the XDG
     Base Directory spec and is ignored.
   - Windows: `%LOCALAPPDATA%\\changeling` and
     `%APPDATA%\\changeling\\config.yaml`, falling back to
     `<profile>\\AppData\\Local|Roaming` when the variables are missing.
     Confidence note: the Windows rules are tested as pure path arithmetic on
     Linux; they have not yet been run on a real Windows machine.

The results database holds fingerprints of the user's own traffic and the
live-capture folder holds raw packets, so created folders are private
(mode 700) where the operating system has permission bits.

`APP_NAME` is the single constant behind the folder names and the
environment-variable prefix. The application is styled "CH4NG3L1NG" where
it is displayed (`DISPLAY_NAME`) and plain "changeling" everywhere a name
has to be typed.

Standard library only, and it imports nothing from the rest of the package,
so every layer may use it without creating an import cycle.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Mapping, Optional

APP_NAME = "changeling"
DISPLAY_NAME = "CH4NG3L1NG"
DISTRIBUTION_NAME = "changeling"
HOME_VARIABLE = f"{APP_NAME.upper()}_HOME"

PACKAGE_DIR = Path(__file__).resolve().parent
# The read-only default shipped inside the package. When installed it seeds
# the per-user copy on first use. In a checkout it is read as it is until the
# Settings drawer saves something, which goes to CHECKOUT_CONFIG_NAME at the
# repository root (git-ignored), so personal tuning can never be committed.
PACKAGED_CONFIG = PACKAGE_DIR / "config" / "config.yaml"
CHECKOUT_CONFIG_NAME = "config.local.yaml"
PACKAGED_REFERENCE = PACKAGE_DIR / "reference" / "reference_table.json"

_PROJECT_NAME = re.compile(r'^\s*name\s*=\s*["\']' + re.escape(DISTRIBUTION_NAME) + r'["\']\s*$', re.M)


class PathsError(Exception):
    """A default folder could not be created. The message names the folder
    and the way out; callers print it and exit, never a traceback."""


@dataclass(frozen=True)
class Dirs:
    data: PurePath           # results.db, live captures
    config_file: PurePath    # the configuration file in use
    gui_workdir: PurePath    # the dashboard's uploads, audit logs and reports


def is_checkout(package_dir: Path) -> bool:
    """True when `package_dir` is this project's package inside its source
    tree (its parent holds a pyproject.toml naming this distribution)."""
    pyproject = Path(package_dir).parent / "pyproject.toml"
    try:
        return bool(_PROJECT_NAME.search(pyproject.read_text(encoding="utf-8")))
    except (OSError, UnicodeDecodeError):
        return False


def resolve_dirs(system: str, env: Mapping[str, str], home: PurePath,
                 checkout_root: Optional[PurePath], flavour=Path) -> Dirs:
    """The folders for one situation. Pure: no filesystem access, nothing is
    created. `flavour` is the path class for values read from `env`
    (PureWindowsPath in tests that describe Windows from Linux)."""
    override = env.get(HOME_VARIABLE)
    if override:
        root = flavour(override)
        return Dirs(data=root / "data", config_file=root / "config.yaml", gui_workdir=root / "data" / "gui")
    if checkout_root is not None:
        return Dirs(data=checkout_root / "data",
                    config_file=checkout_root / CHECKOUT_CONFIG_NAME,
                    gui_workdir=checkout_root / "out" / "gui")
    if system == "Windows":
        local = env.get("LOCALAPPDATA")
        roaming = env.get("APPDATA")
        data = (flavour(local) if local else home / "AppData" / "Local") / APP_NAME
        config = (flavour(roaming) if roaming else home / "AppData" / "Roaming") / APP_NAME
    else:
        data = _xdg(env.get("XDG_DATA_HOME"), home / ".local" / "share", flavour) / APP_NAME
        config = _xdg(env.get("XDG_CONFIG_HOME"), home / ".config", flavour) / APP_NAME
    return Dirs(data=data, config_file=config / "config.yaml", gui_workdir=data / "gui")


def _xdg(value: Optional[str], default: PurePath, flavour) -> PurePath:
    if value and flavour(value).is_absolute():
        return flavour(value)
    return default


def dirs() -> Dirs:
    """The folders for this process. Read fresh on every call (never cached)
    so a changed environment, as in the tests, takes effect."""
    try:
        home = Path.home()
    except (RuntimeError, KeyError):
        # No HOME and no passwd entry (some containers): only CHANGELING_HOME
        # or a checkout can work; anything else fails in ensure_dir with a
        # message that says so.
        home = Path(os.sep) / "nonexistent-home"
    checkout_root = PACKAGE_DIR.parent if is_checkout(PACKAGE_DIR) else None
    env = dict(os.environ)
    if env.get(HOME_VARIABLE):
        # `~/x` and a relative folder mean what a shell user expects, and the
        # result no longer moves when the process changes directory.
        env[HOME_VARIABLE] = str(Path(os.path.abspath(os.path.expanduser(env[HOME_VARIABLE]))))
    return resolve_dirs(platform.system(), env, home, checkout_root)


def uses_checkout_config() -> bool:
    """True when the configuration location is the checkout's local file (a
    source tree, no CHANGELING_HOME): that file is created by the first
    Settings save, never seeded, so the tracked default stays in force and a
    developer's edit to it is not shadowed by a stale copy."""
    return not os.environ.get(HOME_VARIABLE) and is_checkout(PACKAGE_DIR)


def results_db() -> Path:
    return Path(dirs().data) / "results.db"


def live_dir() -> Path:
    return Path(dirs().data) / "live"


def reference_table() -> Path:
    """The optional labels file (enrichment only, never an input to verdicts):
    the user's own `reference_table.json` in the data folder when there is
    one, otherwise the small table shipped in the package."""
    own = Path(dirs().data) / "reference_table.json"
    return own if own.is_file() else PACKAGED_REFERENCE


def gui_workdir() -> Path:
    return Path(dirs().gui_workdir)


def config_file() -> Path:
    return Path(dirs().config_file)


def ensure_dir(path: Path, explicit: bool = False) -> Path:
    """Create `path` (and parents) if missing. Raises PathsError naming the
    folder when that is impossible; never a bare OSError.

    Privacy: the application's own folders hold fingerprints and raw packets
    of the user's traffic, so every folder this function CREATES at or below
    the data folder or the configuration folder is private (mode 700 on
    POSIX) -- including the data folder itself when a subfolder is the first
    thing asked for (the dashboard or a live capture may run before any
    analysis). `mkdir(parents=True, mode=...)` would apply the mode to the
    leaf only. A folder that already exists keeps its permissions: a
    checkout's `data/` or a folder the user prepared is never re-moded.

    `explicit=True` is for a folder the user named with a flag (`--db`,
    `--out-dir`): the error then does not suggest CHANGELING_HOME, which
    would not help."""
    path = Path(path)
    try:
        for folder in _folders_to_create(path):
            folder.mkdir(mode=0o700, exist_ok=True)
    except OSError as exc:
        hint = "" if explicit else f" Set {HOME_VARIABLE} to a writable folder."
        raise PathsError(f"cannot create {path}: {exc.strerror or exc}.{hint}") from exc
    return path


def _folders_to_create(path: Path) -> list:
    """Missing folders from the outermost down to `path`. Folders above an
    application root (e.g. `~/.local/share`) are created with the system's
    default mode first; they are not ours to make private."""
    current = dirs()
    roots = (Path(current.data), Path(current.config_file).parent)
    root = next((r for r in roots if path == r or r in path.parents), None)
    if root is not None and not root.parent.exists():
        root.parent.mkdir(parents=True, exist_ok=True)
    chain = []
    folder = path
    while not folder.exists():
        chain.append(folder)
        if folder.parent == folder:
            break
        folder = folder.parent
    return list(reversed(chain))


def ensure_user_config() -> Path:
    """The configuration file to use, created from the packaged default the
    first time it is needed. The packaged default is never written to.

    A checkout is the exception to "created": its local file exists only once
    Settings were saved (see uses_checkout_config); until then the packaged
    default is returned and nothing is written.

    If the per-user copy cannot be created (read-only home), the packaged
    default is returned: analysis still works with default settings, and the
    Settings drawer reports the write error when the user tries to save."""
    target = config_file()
    if target.is_file():
        return target
    if uses_checkout_config():
        return PACKAGED_CONFIG
    try:
        ensure_dir(target.parent)
        shutil.copyfile(PACKAGED_CONFIG, target)
    except (PathsError, OSError):
        return PACKAGED_CONFIG
    return target
