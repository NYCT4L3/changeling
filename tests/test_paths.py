"""Where the application keeps its data and configuration (changeling.paths).

`resolve_dirs` is pure, so the Windows rules are tested here on Linux with
plain arguments. The filesystem cases run under a CHANGELING_HOME inside
tmp_path whose name has a space and a non-ASCII letter, the shape of a
typical Windows profile folder.
"""

import ast
import os
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from changeling import paths
from changeling.config_manager.config_loader import load_scoring_config_from_file
from changeling.detection.scoring import ScoringConfig

REPO = Path(__file__).resolve().parents[1]
HOME = Path("/home/u")


def test_changeling_home_wins_over_everything():
    dirs = paths.resolve_dirs("Linux", {"CHANGELING_HOME": "/x", "XDG_DATA_HOME": "/d"}, HOME, Path("/repo"))
    assert dirs.data == Path("/x/data")
    assert dirs.config_file == Path("/x/config.yaml")
    assert dirs.gui_workdir == Path("/x/data/gui")


def test_checkout_keeps_the_project_folders():
    dirs = paths.resolve_dirs("Linux", {"XDG_DATA_HOME": "/d"}, HOME, Path("/repo"))
    assert dirs.data == Path("/repo/data")
    assert dirs.config_file == Path("/repo/config.local.yaml")
    assert dirs.gui_workdir == Path("/repo/out/gui")


def test_installed_linux_uses_home_defaults():
    dirs = paths.resolve_dirs("Linux", {}, HOME, None)
    assert dirs.data == Path("/home/u/.local/share/changeling")
    assert dirs.config_file == Path("/home/u/.config/changeling/config.yaml")
    assert dirs.gui_workdir == Path("/home/u/.local/share/changeling/gui")


def test_installed_linux_honours_xdg():
    dirs = paths.resolve_dirs("Linux", {"XDG_DATA_HOME": "/d", "XDG_CONFIG_HOME": "/c"}, HOME, None)
    assert dirs.data == Path("/d/changeling")
    assert dirs.config_file == Path("/c/changeling/config.yaml")


def test_relative_xdg_values_are_ignored():
    """The XDG spec says a relative path is invalid and must be ignored."""
    dirs = paths.resolve_dirs("Linux", {"XDG_DATA_HOME": "share", "XDG_CONFIG_HOME": ""}, HOME, None)
    assert dirs.data == Path("/home/u/.local/share/changeling")
    assert dirs.config_file == Path("/home/u/.config/changeling/config.yaml")


def test_installed_windows_uses_appdata():
    env = {"LOCALAPPDATA": r"C:\Users\Zoë K\AppData\Local", "APPDATA": r"C:\Users\Zoë K\AppData\Roaming"}
    dirs = paths.resolve_dirs("Windows", env, PureWindowsPath(r"C:\Users\Zoë K"), None, flavour=PureWindowsPath)
    assert dirs.data == PureWindowsPath(r"C:\Users\Zoë K\AppData\Local\changeling")
    assert dirs.config_file == PureWindowsPath(r"C:\Users\Zoë K\AppData\Roaming\changeling\config.yaml")
    assert dirs.gui_workdir == PureWindowsPath(r"C:\Users\Zoë K\AppData\Local\changeling\gui")


def test_installed_windows_without_the_variables_falls_back_to_the_profile():
    dirs = paths.resolve_dirs("Windows", {}, PureWindowsPath(r"C:\Users\u"), None, flavour=PureWindowsPath)
    assert dirs.data == PureWindowsPath(r"C:\Users\u\AppData\Local\changeling")
    assert dirs.config_file == PureWindowsPath(r"C:\Users\u\AppData\Roaming\changeling\config.yaml")


def test_is_checkout_true_for_this_repository():
    assert paths.is_checkout(REPO / "changeling")


def test_is_checkout_false_under_another_projects_pyproject(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "something-else"\n', encoding="utf-8")
    package = tmp_path / "changeling"
    package.mkdir()
    assert not paths.is_checkout(package)


def test_is_checkout_false_without_a_pyproject(tmp_path):
    package = tmp_path / "site-packages" / "changeling"
    package.mkdir(parents=True)
    assert not paths.is_checkout(package)


@pytest.fixture
def odd_home(tmp_path, monkeypatch):
    home = tmp_path / "hö me dir"
    monkeypatch.setenv("CHANGELING_HOME", str(home))
    return home


def test_named_locations_follow_the_home(odd_home):
    assert paths.results_db() == odd_home / "data" / "results.db"
    assert paths.live_dir() == odd_home / "data" / "live"
    assert paths.config_file() == odd_home / "config.yaml"


def test_user_config_is_seeded_from_the_packaged_default(odd_home):
    packaged_before = paths.PACKAGED_CONFIG.read_bytes()
    created = paths.ensure_user_config()
    assert created == odd_home / "config.yaml"
    assert created.read_bytes() == packaged_before
    assert paths.PACKAGED_CONFIG.read_bytes() == packaged_before


def test_an_existing_user_config_is_left_alone(odd_home):
    created = paths.ensure_user_config()
    created.write_text("thresholds:\n  flagged_min_score: 55\n", encoding="utf-8")
    assert paths.ensure_user_config().read_text(encoding="utf-8") == "thresholds:\n  flagged_min_score: 55\n"


def test_unwritable_config_folder_falls_back_to_the_packaged_default(tmp_path, monkeypatch):
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("CHANGELING_HOME", str(blocker / "below"))
    assert paths.ensure_user_config() == paths.PACKAGED_CONFIG


def test_ensure_dir_reports_the_folder_and_the_way_out(tmp_path):
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(paths.PathsError) as error:
        paths.ensure_dir(blocker / "below")
    assert str(blocker / "below") in str(error.value)
    assert "CHANGELING_HOME" in str(error.value)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_created_folders_are_private(odd_home):
    created = paths.ensure_dir(odd_home / "data")
    assert stat.S_IMODE(created.stat().st_mode) == 0o700


def test_results_db_and_live_folder_work_under_an_odd_home(odd_home):
    from changeling.storage.results_db import ResultsDB

    paths.ensure_dir(paths.results_db().parent)
    db = ResultsDB(paths.results_db())
    db.close()
    assert paths.results_db().is_file()
    assert paths.ensure_dir(paths.live_dir()).is_dir()


@pytest.mark.parametrize("text", ["{}\n", "thresholds:\n  flagged_min_score: null\nweights:\n  tls_weight: null\n"])
def test_an_older_or_all_null_user_config_loads_the_defaults(odd_home, text):
    path = paths.ensure_user_config()
    path.write_text(text, encoding="utf-8")
    assert load_scoring_config_from_file(path) == ScoringConfig()


def test_a_corrupt_user_config_names_the_file(odd_home):
    path = paths.ensure_user_config()
    path.write_text("thresholds: [unclosed\n", encoding="utf-8")
    with pytest.raises(Exception) as error:
        load_scoring_config_from_file(path)
    assert str(path) in str(error.value)


def test_paths_module_is_standard_library_only():
    from tests.import_scan import imported_modules

    imported = {name.split(".")[0] for name in imported_modules(REPO / "changeling" / "paths.py")}
    assert "changeling" not in imported
    assert imported <= {"os", "platform", "shutil", "pathlib", "typing", "dataclasses", "re", "__future__"}


def test_reference_table_prefers_the_users_own_file(odd_home):
    assert paths.reference_table() == paths.PACKAGED_REFERENCE
    assert paths.PACKAGED_REFERENCE.is_file()
    own = paths.ensure_dir(odd_home / "data") / "reference_table.json"
    own.write_text("{}", encoding="utf-8")
    assert paths.reference_table() == own


# ---------- final review: privacy of created folders, missing HOME ----------

@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
@pytest.mark.parametrize("below", ["gui", "live/20261110T000000Z", "gui/live/x"])
def test_the_data_folder_is_private_whichever_subfolder_is_created_first(odd_home, below):
    """The GUI or a live capture may be the first thing ever run: the data
    folder itself (which will hold results.db) must still be created 700,
    not only the leaf that was asked for."""
    paths.ensure_dir(odd_home / "data" / below)
    for folder in (odd_home / "data", odd_home / "data" / below):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700, folder


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_starting_the_dashboard_first_leaves_the_data_folder_private(odd_home):
    from changeling.gui.service import Dashboard

    Dashboard(paths.gui_workdir())
    assert stat.S_IMODE((odd_home / "data").stat().st_mode) == 0o700


def test_an_existing_folder_keeps_its_permissions(tmp_path, monkeypatch):
    """A checkout's own data/ folder (or one the user made) is never re-moded."""
    home = tmp_path / "home"
    (home / "data").mkdir(parents=True)
    (home / "data").chmod(0o755)
    monkeypatch.setenv("CHANGELING_HOME", str(home))
    paths.ensure_dir(home / "data" / "gui")
    assert stat.S_IMODE((home / "data").stat().st_mode) == 0o755


def test_without_a_home_the_error_says_what_to_set(monkeypatch):
    def no_home():
        raise RuntimeError("Could not determine home directory.")

    # Every variable that could point at a real folder is removed first: this
    # test must fail to create anything, never succeed somewhere real.
    for variable in ("CHANGELING_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA", "APPDATA"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(paths, "is_checkout", lambda package_dir: False)
    monkeypatch.setattr(paths.Path, "home", staticmethod(no_home))
    target = paths.results_db().parent
    assert "nonexistent-home" in str(target)
    with pytest.raises(paths.PathsError) as error:
        paths.ensure_dir(target)
    assert "CHANGELING_HOME" in str(error.value)


def test_an_explicit_folder_error_does_not_suggest_the_home_variable(tmp_path):
    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(paths.PathsError) as error:
        paths.ensure_dir(blocker / "below", explicit=True)
    assert "CHANGELING_HOME" not in str(error.value) and str(blocker / "below") in str(error.value)


def test_settings_never_write_into_the_packaged_default(tmp_path, monkeypatch):
    """When the per-user config cannot be created the packaged default is
    read; in an installed copy a Settings save must refuse rather than edit
    the file inside site-packages (a pipx venv is user-writable)."""
    from changeling.config_manager.config_loader import ConfigError
    from changeling.gui import service

    blocker = tmp_path / "a-file"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("CHANGELING_HOME", str(blocker / "below"))
    monkeypatch.setattr(service, "DEFAULT_CONFIG_PATH", None)
    monkeypatch.setattr(paths, "is_checkout", lambda package_dir: False)
    before = paths.PACKAGED_CONFIG.read_bytes()
    dashboard = service.Dashboard(tmp_path / "gui", results_db_path=tmp_path / "r.db")
    assert dashboard.config_path == paths.PACKAGED_CONFIG
    with pytest.raises(ConfigError) as error:
        dashboard.save_settings({"flagged_min_score": 45})
    assert "CHANGELING_HOME" in str(error.value)
    assert paths.PACKAGED_CONFIG.read_bytes() == before


# ---- checkout: Settings go to an ignored config.local.yaml, never the tracked default ----

def test_checkout_configuration_is_a_local_ignored_file():
    dirs = paths.resolve_dirs("Linux", {}, HOME, Path("/repo"))
    assert dirs.config_file == Path("/repo/config.local.yaml")
    ignored = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "/config.local.yaml" in ignored


@pytest.fixture
def fake_checkout(tmp_path, monkeypatch):
    """paths.dirs() as in a source checkout rooted at tmp_path/repo."""
    root = tmp_path / "repo"
    root.mkdir()
    real = paths.resolve_dirs
    monkeypatch.delenv("CHANGELING_HOME", raising=False)
    monkeypatch.setattr(paths, "resolve_dirs",
                        lambda system, env, home, checkout_root, flavour=Path: real(system, env, home, root, flavour))
    monkeypatch.setattr(paths, "is_checkout", lambda package_dir: True)
    return root


def test_checkout_reads_the_packaged_default_until_settings_are_saved(fake_checkout):
    assert paths.ensure_user_config() == paths.PACKAGED_CONFIG
    assert not (fake_checkout / "config.local.yaml").exists()      # nothing is seeded by reading
    (fake_checkout / "config.local.yaml").write_text("thresholds:\n  flagged_min_score: 55\n", encoding="utf-8")
    assert paths.ensure_user_config() == fake_checkout / "config.local.yaml"


def test_checkout_settings_save_writes_the_local_file_not_the_packaged_one(fake_checkout, tmp_path, monkeypatch):
    from changeling.config_manager.config_loader import ConfigError
    from changeling.gui import service

    monkeypatch.setattr(service, "DEFAULT_CONFIG_PATH", None)
    before = paths.PACKAGED_CONFIG.read_bytes()
    dashboard = service.Dashboard(tmp_path / "gui", results_db_path=tmp_path / "r.db")
    assert dashboard.config_path == paths.PACKAGED_CONFIG
    local = fake_checkout / "config.local.yaml"
    with pytest.raises(ConfigError):
        dashboard.save_settings({"flagged_min_score": -1})
    assert not local.exists() and dashboard.config_path == paths.PACKAGED_CONFIG     # a refused save leaves nothing
    dashboard.save_settings({"flagged_min_score": 45})
    assert paths.PACKAGED_CONFIG.read_bytes() == before
    assert dashboard.config_path == local
    assert load_scoring_config_from_file(local).flagged_min_score == 45
    assert {f["name"]: f["value"] for f in dashboard.settings()["fields"]}["flagged_min_score"] == 45
    # a new dashboard (the next start) picks the local file up
    assert service.Dashboard(tmp_path / "gui2", results_db_path=tmp_path / "r.db").config_path == local


# ---- CHANGELING_HOME given as ~ or a relative path ----

def test_home_override_is_expanded_and_made_absolute(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CHANGELING_HOME", "~/cl")
    assert paths.results_db() == tmp_path / "cl" / "data" / "results.db"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CHANGELING_HOME", "rel/home")
    assert paths.config_file() == tmp_path / "rel" / "home" / "config.yaml"
