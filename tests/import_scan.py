"""The one import scanner behind the "never imports X" invariant tests.

Each invariant test used its own few lines of `ast` and only looked at the
module name of an import statement, so three ordinary spellings slipped
through every one of them:

    from changeling import storage          # module "changeling", name "storage"
    from .. import storage                  # relative, no module at all
    from ..storage import results_db        # relative module "storage"

`imported_modules` returns every dotted name a file's import statements can
bind, with relative imports resolved against the file's own package:

    import a.b              -> a.b
    from a.b import c       -> a.b and a.b.c   (c may be a submodule)
    from . import c         -> <package>.c
    from ..x import c       -> <parent>.x and <parent>.x.c

It reads source text only (nothing is imported), so mentions in comments,
docstrings and strings never count.
"""

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _package_of(path: Path) -> list:
    """The dotted package a source file lives in, as parts (["changeling",
    "detection"] for changeling/detection/scoring.py)."""
    try:
        parts = list(Path(path).resolve().relative_to(REPO).parts[:-1])
    except ValueError:
        parts = []
    return parts


def imported_modules(path, top_level_only: bool = False, source: str = None, package=None) -> set:
    """Every dotted name imported by the file at `path`. `top_level_only`
    looks at module-level statements only (imports inside functions are
    deliberate lazy imports in some modules). `source` / `package` let a test
    scan a snippet as if it were that file."""
    path = Path(path)
    tree = ast.parse(path.read_text(encoding="utf-8") if source is None else source)
    package = _package_of(path) if package is None else list(package)
    nodes = tree.body if top_level_only else ast.walk(tree)
    names = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package[:len(package) - (node.level - 1)] if node.level > 1 else list(package)
                base = base + (node.module.split(".") if node.module else [])
            else:
                base = node.module.split(".")
            module = ".".join(base)
            if module:
                names.add(module)
            names.update(".".join(base + [alias.name]) for alias in node.names if alias.name != "*")
    return names


def imports_any(path, forbidden, **kwargs) -> set:
    """The imported names of `path` that are one of `forbidden` or inside it."""
    return {name for name in imported_modules(path, **kwargs)
            if any(name == f or name.startswith(f + ".") for f in forbidden)}
