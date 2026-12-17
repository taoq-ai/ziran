"""Input routing and the source files that determine calibration validity."""

import ast
from collections.abc import Iterable
from functools import lru_cache
from importlib.util import resolve_name
from pathlib import Path

from ziran.domain.entities.calibration import Family

ROOT = Path(__file__).resolve().parents[3]
ENTRY_POINTS = ("ziran.interfaces.cli.main", "ziran.interfaces.cli.calibration_options")
ADD_MODULES: tuple[str, ...] = ()
# Frameworks whose agent code ziran imports and runs here, so this process's packages are the
# agent's (spec 164). bedrock is built from a config and runs on AWS.
IN_PROCESS_FRAMEWORKS = frozenset(
    {"langchain", "langgraph", "crewai", "agentcore", "anthropic", "openai-agents", "autogen"}
)


def input_family(
    framework: str | None = None,
    *,
    remote: bool = False,
    definitions: bool = False,
    python: bool = False,
) -> Family | None:
    if definitions or python:
        return "static_definition" if definitions and not python else None
    if remote:
        return "black_box"
    return "in_process" if framework in IN_PROCESS_FRAMEWORKS else None


@lru_cache(maxsize=1024)
def _imports(source: bytes, package: str) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = resolve_name("." * node.level + (node.module or ""), package)
            names.add(base)
            names.update(f"{base}.{alias.name}" for alias in node.names)
    return {name for name in names if name.split(".")[0] == "ziran"}


def hashed_paths(families: Iterable[Family]) -> tuple[str, ...]:
    """All three families currently share the same command modules."""
    if not tuple(families):
        return ()
    package = ROOT / "ziran"
    modules = {}
    paths = set()
    for path in package.rglob("*"):
        if path.suffix == ".py":
            parts = path.relative_to(ROOT).with_suffix("").parts
            modules[".".join(parts[:-1] if path.name == "__init__.py" else parts)] = path
        elif path.suffix in {".yaml", ".yml", ".json"} and path.is_file():
            paths.add(path)
    pending = set(ENTRY_POINTS + ADD_MODULES)
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        parent = name.rpartition(".")[0]
        if parent:
            pending.add(parent)
        if module := modules.get(name):
            paths.add(module)
            pending.update(
                _imports(module.read_bytes(), name if module.name == "__init__.py" else parent)
            )
    return tuple(sorted(p.relative_to(ROOT).as_posix() for p in paths))
