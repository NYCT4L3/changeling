"""The root store is the ONE place the public root list (certifi) enters.
Missing or broken, it must leave every flow unjudged and every command
working (review focus 5)."""

import builtins
import datetime
from pathlib import Path

import pytest

from changeling.fingerprinting import root_store
from tests import import_scan

PACKAGE = Path(root_store.__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def fresh_cache():
    root_store.reset_cache()
    yield
    root_store.reset_cache()


def test_load_reports_version_and_date():
    certifi = pytest.importorskip("certifi")
    store = root_store.load()
    assert store is not None and len(store) > 50
    assert store.version == certifi.__version__
    assert isinstance(store.date, datetime.date)
    assert root_store.load() is store                      # read once per process


@pytest.mark.parametrize("version, expected", [
    ("2026.07.22", datetime.date(2026, 7, 22)),
    ("2024.2.2", datetime.date(2024, 2, 2)),
    ("2020.4.5.1", datetime.date(2020, 4, 5)),             # certifi has shipped a same-day second release this way
    ("2026.13.40", None), ("1.2.3", None), ("", None), (None, None), ("2026.07.22rc1", None), (20260722, None),
])
def test_version_to_date(version, expected):
    assert root_store.version_date(version) == expected


def test_unparseable_version_gives_no_date(monkeypatch):
    certifi = pytest.importorskip("certifi")
    monkeypatch.setattr(certifi, "__version__", "custom-build")
    store = root_store.load()
    assert store is not None and store.version == "custom-build" and store.date is None


def test_missing_certifi_gives_none(monkeypatch):
    real_import = builtins.__import__

    def no_certifi(name, *args, **kwargs):
        if name == "certifi":
            raise ImportError("No module named 'certifi'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_certifi)
    assert root_store.load() is None


@pytest.mark.parametrize("content", [None, b"", b"not a certificate bundle",
                                     b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"])
def test_unreadable_bundle_file_gives_none(monkeypatch, tmp_path, content):
    certifi = pytest.importorskip("certifi")
    path = tmp_path / "cacert.pem"
    if content is not None:
        path.write_bytes(content)
    monkeypatch.setattr(certifi, "where", lambda: str(path))
    assert root_store.load() is None


def test_only_the_root_store_imports_certifi():
    offenders = [str(path.relative_to(PACKAGE)) for path in sorted(PACKAGE.rglob("*.py"))
                 if any(m == "certifi" or m.startswith("certifi.") for m in import_scan.imported_modules(path))]
    assert offenders == ["fingerprinting/root_store.py"]


def test_root_store_boundary():
    forbidden = ("changeling.storage", "changeling.reference", "changeling.explanation")
    assert not import_scan.imports_any(root_store.__file__, forbidden)


def test_one_unreadable_root_does_not_lose_the_rest(monkeypatch, tmp_path):
    """Found on the real list: one root has a non-positive serial number,
    which `cryptography` warns it will refuse in a future release. Reading
    the bundle in one call would then lose EVERY root and silently switch the
    check off; roots are read one by one and a bad one is skipped."""
    from cryptography.hazmat.primitives.serialization import Encoding

    from tests.chain_fixtures import make_hierarchy

    certifi = pytest.importorskip("certifi")
    h = make_hierarchy()
    path = tmp_path / "cacert.pem"
    path.write_bytes(b"# comment\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                     + h.root.public_bytes(Encoding.PEM))
    monkeypatch.setattr(certifi, "where", lambda: str(path))
    store = root_store.load()
    assert store is not None and len(store) == 1


def test_loading_survives_warnings_as_errors():
    import warnings

    pytest.importorskip("certifi")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        store = root_store.load()
    assert store is not None and len(store) > 50
