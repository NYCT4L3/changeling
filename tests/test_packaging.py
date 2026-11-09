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

APPROVED_RUNTIME_DEPENDENCIES = {"scapy", "cryptography", "hpack", "brotli", "pyyaml", "matplotlib"}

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


def test_runtime_dependencies_are_the_approved_six():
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


def test_wheel_contains_static_and_config():
    import zipfile

    wheels = sorted((ROOT / "dist").glob("changeling-*.whl"))
    if not wheels:
        pytest.skip("no wheel built (run `uv build --wheel`)")
    names = set(zipfile.ZipFile(wheels[-1]).namelist())
    for needed in ("changeling/gui/static/index.html", "changeling/gui/static/theme.css",
                   "changeling/gui/static/js/app.js", "changeling/gui/static/fonts/ChakraPetch-SemiBold.woff2",
                   "changeling/config/config.yaml", "changeling/reference/reference_table.json",
                   "changeling/paths.py"):
        assert needed in names, needed
    assert not [n for n in names if n.startswith(("tests/", "captures/", "tools/")) or n.endswith((".pcap", ".pcapng"))]
    assert any(n.endswith("licenses/LICENSE") for n in names)
    assert any(n.endswith("licenses/NOTICE") for n in names)
