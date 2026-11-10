"""The shared import scanner must see every spelling of an import."""
import pytest

from tests.import_scan import REPO, imported_modules, imports_any

FILE = REPO / "changeling" / "detection" / "scoring.py"


@pytest.mark.parametrize("source", [
    "import changeling.storage.results_db",
    "from changeling.storage import results_db",
    "from changeling.storage.results_db import ResultsDB",
    "from changeling import storage",
    "from .. import storage",
    "from ..storage import results_db",
    "from ..storage.results_db import ResultsDB",
    "def f():\n    from .. import storage",
    "import changeling.storage as s",
])
def test_every_spelling_of_a_forbidden_import_is_seen(source):
    assert imports_any(FILE, ["changeling.storage"], source=source)


@pytest.mark.parametrize("source", [
    "from . import scoring",                       # changeling.detection.scoring
    "from .consistency import run_all_checks",
    "from changeling import paths",
    "import changeling.storage_tools",             # a sibling name, not inside the package
    "# from changeling import storage\nx = 'import changeling.storage'",
])
def test_allowed_imports_are_not_flagged(source):
    assert not imports_any(FILE, ["changeling.storage"], source=source)


def test_relative_imports_resolve_against_the_files_package():
    assert "changeling.detection.scoring" in imported_modules(FILE, source="from . import scoring")
    assert "changeling.storage" in imported_modules(FILE, source="from .. import storage")


def test_top_level_only_ignores_lazy_imports():
    source = "import os\ndef f():\n    from changeling import reference\n"
    assert not imports_any(FILE, ["changeling.reference"], source=source, top_level_only=True)
    assert imports_any(FILE, ["changeling.reference"], source=source)
