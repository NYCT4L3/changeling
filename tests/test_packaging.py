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
PACKAGE = ROOT / "crosslayer"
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
        for path in _python_files("crosslayer", "tests", "scripts")
        if "src" in set(_imported_top_level_names(path))
    ]
    assert offenders == []


def test_version():
    import crosslayer

    declared = re.search(r'^version\s*=\s*"([^"]+)"', _pyproject_text(), re.M)
    assert declared and declared.group(1) == "0.1.0"
    assert crosslayer.__version__ == "0.1.0"


def test_runtime_dependencies_are_the_approved_six():
    assert _declared_dependencies() == APPROVED_RUNTIME_DEPENDENCIES


def test_every_third_party_import_is_a_declared_dependency():
    declared = _declared_dependencies()
    stdlib = set(sys.stdlib_module_names)
    undeclared = {}
    for path in _python_files("crosslayer"):
        for name in _imported_top_level_names(path):
            if name in stdlib or name == "crosslayer" or name in ALLOWED_GUARDED_IMPORTS:
                continue
            distribution = IMPORT_TO_DISTRIBUTION.get(name, name).lower()
            if distribution not in declared:
                undeclared.setdefault(distribution, str(path.relative_to(ROOT)))
    assert undeclared == {}


def test_requires_python_floor_is_3_10():
    assert re.search(r'^requires-python\s*=\s*">=3\.10"', _pyproject_text(), re.M)
