"""``--help`` for the examples that take no arguments."""

from __future__ import annotations

import ast
import importlib
import sys
from pathlib import Path


def handle_help(path: str, *, argparse_follows: bool = False) -> None:
    """On ``--help``, import all that the script at *path* imports, then print its docstring.

    The imports inside functions count too, so a missing package fails here and not
    halfway through a run. With ``argparse_follows`` the script's own parser lists the
    options next; otherwise this exits.
    """
    if not {"-h", "--help"} & set(sys.argv[1:]):
        return
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                importlib.import_module(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            module = importlib.import_module(node.module)
            for alias in node.names:
                if alias.name != "*" and not hasattr(module, alias.name):
                    importlib.import_module(f"{node.module}.{alias.name}")
    print(ast.get_docstring(tree))
    print("\nImports OK: everything this example imports is installed.", flush=True)
    if not argparse_follows:
        sys.exit(0)
