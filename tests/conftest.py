"""Shared test setup."""

from pathlib import Path

import pytest

REAL_CONFIG = Path(__file__).resolve().parents[1] / "changeling" / "config" / "config.yaml"
_REAL_CONFIG_BYTES = REAL_CONFIG.read_bytes()


@pytest.fixture(autouse=True)
def _isolated_results_db(tmp_path, monkeypatch):
    """`analyze` stores runs in data/results.db by default; tests must never
    write into the real database."""
    monkeypatch.setattr("changeling.cli.DEFAULT_DB", tmp_path / "results.db")
    monkeypatch.setattr("changeling.gui.service.DEFAULT_RESULTS_DB", tmp_path / "gui_results.db")


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    """Every default location (changeling.paths) resolves inside tmp_path, so
    a code path that forgets the redirects above still cannot reach the real
    data/ folder, the real configuration or the user's home."""
    monkeypatch.setenv("CHANGELING_HOME", str(tmp_path / "home"))


@pytest.fixture(autouse=True)
def _isolated_config(tmp_path, monkeypatch):
    """The GUI's Settings drawer writes changeling/config/config.yaml; tests write a tmp
    copy instead."""
    copy = tmp_path / "config.yaml"
    copy.write_bytes(_REAL_CONFIG_BYTES)
    monkeypatch.setattr("changeling.gui.service.DEFAULT_CONFIG_PATH", copy)


def pytest_sessionfinish(session, exitstatus):
    """Fail the run if any test changed the real changeling/config/config.yaml."""
    if REAL_CONFIG.read_bytes() != _REAL_CONFIG_BYTES:
        REAL_CONFIG.write_bytes(_REAL_CONFIG_BYTES)
        session.exitstatus = 1
        print("\nERROR: a test modified changeling/config/config.yaml (restored).")
