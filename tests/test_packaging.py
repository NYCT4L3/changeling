"""Packaging facts a release depends on.

These are cheap text/AST checks: the package has one name, declares exactly
the dependencies it imports, and ships the licence files it promises. They
exist because none of this is exercised by running from a checkout -- a
missing dependency or data file only shows up on somebody else's machine.
"""

import ast
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "changeling"
PYPROJECT = ROOT / "pyproject.toml"

APPROVED_RUNTIME_DEPENDENCIES = {"certifi", "scapy", "cryptography", "hpack", "brotli", "pyyaml", "matplotlib"}

# import name -> distribution name, where they differ
IMPORT_TO_DISTRIBUTION = {"yaml": "pyyaml"}

# `compression.zstd` is standard library from Python 3.14 on; older Pythons
# don't list it in sys.stdlib_module_names and the import is guarded.
ALLOWED_GUARDED_IMPORTS = {"compression"}


def _python_files(*folders):
    for folder in folders:
        for path in sorted((ROOT / folder).rglob("*.py")):
            if "__pycache__" not in path.parts:
                yield path


def _imported_top_level_names(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.module.split(".")[0]


def _pyproject_text():
    return PYPROJECT.read_text(encoding="utf-8")


def _declared_dependencies():
    """Names in `[project] dependencies = [...]`, lower-cased.

    Parsed with a regex on purpose: `tomllib` only exists from Python 3.11
    and the project supports 3.10.
    """
    block = re.search(r"^dependencies\s*=\s*\[(.*?)^\]", _pyproject_text(), re.S | re.M)
    assert block, "pyproject.toml has no [project] dependencies list"
    names = re.findall(r'"\s*([A-Za-z0-9_.-]+)', block.group(1))
    return {name.lower() for name in names}


def test_no_module_named_src_is_imported():
    offenders = [
        f"{path.relative_to(ROOT)}"
        for path in _python_files("changeling", "tests", "scripts")
        if "src" in set(_imported_top_level_names(path))
    ]
    assert offenders == []


def test_version():
    import changeling

    declared = re.search(r'^version\s*=\s*"([^"]+)"', _pyproject_text(), re.M)
    assert declared and declared.group(1) == "0.1.0"
    assert changeling.__version__ == "0.1.0"


def test_runtime_dependencies_are_the_approved_seven():
    assert _declared_dependencies() == APPROVED_RUNTIME_DEPENDENCIES


def test_every_third_party_import_is_a_declared_dependency():
    declared = _declared_dependencies()
    stdlib = set(sys.stdlib_module_names)
    undeclared = {}
    for path in _python_files("changeling"):
        for name in _imported_top_level_names(path):
            if name in stdlib or name == "changeling" or name in ALLOWED_GUARDED_IMPORTS:
                continue
            distribution = IMPORT_TO_DISTRIBUTION.get(name, name).lower()
            if distribution not in declared:
                undeclared.setdefault(distribution, str(path.relative_to(ROOT)))
    assert undeclared == {}


def test_requires_python_floor_is_3_10():
    assert re.search(r'^requires-python\s*=\s*">=3\.10"', _pyproject_text(), re.M)


# ---------- release files ----------

def test_licence_is_mit_under_the_public_handle():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in text and "NYCT4L3" in text


def test_notice_states_the_ja4_licences_and_points_at_real_files():
    text = (ROOT / "NOTICE").read_text(encoding="utf-8")
    for phrase in ("BSD 3-Clause", "FoxIO License 1.1", "non-commercial", "JA4S", "JA4H", "JA4X", "JA4T",
                   "Chakra Petch"):
        assert phrase in text, phrase
    mentioned = re.findall(r"licenses/[\w.+-]+", text)
    assert len(mentioned) >= 3
    for relative in mentioned:
        assert (ROOT / relative).is_file(), relative


def test_no_test_depends_on_private_files():
    """The author's own captures and tools are not in the repository, so a
    test may only touch them behind an existence check (the labeled-capture
    tests build their own labels files)."""
    offenders = []
    for path in _python_files("tests"):
        if path.name == "test_packaging.py":
            continue
        text = path.read_text(encoding="utf-8")
        if re.search(r"""(?i)\b(root|parent|parents\[\d+\])\s*/\s*["']capture\.pcap["']""", text):
            offenders.append(path.name)
    assert offenders == []


def test_gitignore_covers_private_data():
    import shutil
    import subprocess

    if not shutil.which("git") or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    private = ["captures/labels.yaml", "tools/curl-impersonate/curl_chrome100", "capture.pcap", "project.zip",
               "out/gui/audit.jsonl", "data/results.db", "data/live/x/capture.pcap", "keys.keylog",
               "dist/x.whl", "CLAUDE.md", "docs/superpowers/plans/x.md"]
    done = subprocess.run(["git", "check-ignore", "--no-index", *private], cwd=ROOT, capture_output=True, text=True)
    assert sorted(done.stdout.split()) == sorted(private)


def _newest_packaged_source() -> float:
    """mtime of the newest file that goes into the wheel."""
    files = [p for p in (ROOT / "changeling").rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    files += [ROOT / name for name in ("pyproject.toml", "LICENSE", "NOTICE", "README.md")]
    return max(p.stat().st_mtime for p in files if p.exists())


def _fresh_wheel(dist=None, newest_source=None):
    """The newest wheel in dist/, or skip. A wheel older than the sources it
    was built from is skipped too: checking it would pass or fail for what the
    package USED to contain. (Building one here needs the network for the
    build backend, which the suite never uses.)"""
    wheels = sorted((dist or ROOT / "dist").glob("changeling-*.whl"), key=lambda p: p.stat().st_mtime)
    if not wheels:
        pytest.skip("no wheel built (run `uv build --wheel`)")
    newest_source = _newest_packaged_source() if newest_source is None else newest_source
    if wheels[-1].stat().st_mtime < newest_source:
        pytest.skip(f"{wheels[-1].name} is older than the sources (run `uv build --wheel` again)")
    return wheels[-1]


def test_a_stale_wheel_is_not_checked(tmp_path):
    import os

    old, new = tmp_path / "changeling-0.0.1-py3-none-any.whl", tmp_path / "changeling-0.1.0-py3-none-any.whl"
    for path, when in ((old, 1000), (new, 2000)):
        path.write_bytes(b"")
        os.utime(path, (when, when))
    assert _fresh_wheel(tmp_path, newest_source=1500) == new          # newest by time, and newer than the sources
    with pytest.raises(pytest.skip.Exception, match="older than the sources"):
        _fresh_wheel(tmp_path, newest_source=2500)
    with pytest.raises(pytest.skip.Exception, match="no wheel built"):
        _fresh_wheel(tmp_path / "empty", newest_source=0)


def test_wheel_contains_static_and_config():
    import zipfile

    wheel = _fresh_wheel()
    names = set(zipfile.ZipFile(wheel).namelist())
    for needed in ("changeling/gui/static/index.html", "changeling/gui/static/theme.css",
                   "changeling/gui/static/js/app.js", "changeling/gui/static/fonts/ChakraPetch-SemiBold.woff2",
                   "changeling/config/config.yaml", "changeling/reference/reference_table.json",
                   "changeling/paths.py"):
        assert needed in names, needed
    assert not [n for n in names if n.startswith(("tests/", "captures/", "tools/")) or n.endswith((".pcap", ".pcapng"))]
    assert any(n.endswith("licenses/LICENSE") for n in names)
    assert any(n.endswith("licenses/NOTICE") for n in names)
