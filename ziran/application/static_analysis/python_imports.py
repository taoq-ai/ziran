"""What an imported name stands for in another file of the audited folder (spec 258).

The folder is untrusted and is the border: a file outside of it is never opened, and nothing is
imported or run. An import that leads to no file, to two, or over a limit stays what it is in one
file alone: a name from outside, which is a gap.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import TYPE_CHECKING

from ziran.application.hybrid.mask import mask
from ziran.application.static_analysis.python_names import MAX_SOURCE, parse_python
from ziran.application.static_analysis.python_scopes import BY_ID, MAX_NAME, MAX_PATH, Bound, Names
from ziran.application.static_analysis.python_tools import _effect, _is_library
from ziran.domain.text import printable

if TYPE_CHECKING:
    from collections.abc import Iterable

# Libraries that the tables of python_tools know, but not by this name alone.
_KNOWN = re.compile(
    "aiofiles|pandas|polars|langchain(?:_core|_community)?|langgraph|crewai(?:_tools)?|deepagents|agents"
)
_MAX_FOLDERS = 30  # above a file, for an absolute import
_MAX_CHAIN = 20  # files that hand on one name
_MAX_NODES = 1_000_000  # of the syntax trees kept for one folder, some 10 MB of usual code
_MAX_NODES_OF_AGENT = 300_000  # of the files that the agents of one file pull in
_MAX_WORK = 5_000_000  # nodes and steps for all agent files that open another one
# For each of them, some ten times what it takes. The clock would give a slow machine other gaps
# than a fast one, and an unchanged folder would then fail against its baseline.
_SECONDS_OF_WORK = 20e-6


class Folder:
    """The Python files of the audited folder that agents import, each read once."""

    def __init__(self, root: Path, skip: Iterable[str]) -> None:
        self.given, self._root, self._skip = root, root.resolve(), frozenset(skip)
        self._files: dict[Path, Names | None] = {}
        self._found: dict[tuple[Path, int, str], Path | None] = {}
        self._nodes = _MAX_NODES
        self.work = _MAX_WORK

    def find(self, file: Path, level: int, module: str) -> Path | None:
        """The one file, or else the one folder, that *module* is for an import in *file*.

        All three are named from the audited folder on.
        """
        key = file, level, module
        if key not in self._found:
            above = len(file.parts)  # a look at the disk in each, slower with a longer path
            self.work -= above * (20 + above // 10)
            self._found[key] = self._look(file, level, module)
        return self._found[key]

    def _look(self, file: Path, level: int, module: str) -> Path | None:
        above = [file.parent, *file.parent.parents]
        bases = above[level - 1 : level] if level else [*above, Path("src")]
        if not level and len(above) > _MAX_FOLDERS + 1:  # with the audited one
            return None
        parts = module.split(".") if module else []
        places = list(dict.fromkeys(base.joinpath(*parts) for base in bases))
        files = [p.with_name(f"{p.name}.py") for p in places if parts]
        files += [p / "__init__.py" for p in places]
        found = [f for f in files if (level or f != file) and self._holds(f)]
        found = found or [p for p in places if self._holds(p, folder=True)]
        return found[0] if len(found) == 1 else None

    def _holds(self, place: Path, *, folder: bool = False) -> bool:
        """Whether *place* is there, and inside the audited folder with all links followed."""
        path = self._root / place
        try:
            if not (path.is_dir() if folder else path.is_file()):
                return False
            real = path.resolve().relative_to(self._root)
        except (OSError, ValueError, RuntimeError):  # too long a name, outside, a loop of links
            return False
        return self._skip.isdisjoint((*place.parts, *real.parts))

    def is_full(self, place: Path) -> bool:
        return self._nodes <= 0 and place not in self._files

    def open(self, place: Path) -> Names | None:
        if place not in self._files:
            self._files[place] = self._read(place)
        return self._files[place]

    def _read(self, place: Path) -> Names | None:
        path, names, size = self._root / place, None, 0
        if path.is_dir():
            return Names(ast.Module([], []))
        try:
            with path.open("rb") as file:
                source = file.read(MAX_SOURCE + 1)
            size = len(source) // 10  # so that a file that cannot be parsed counts too
            tree, cut, _ = parse_python(source)
            names = Names(tree) if tree and not cut else None
        except Exception:  # whatever a hostile file provokes, it is only not followed
            names = None
        self._nodes -= size + (len(names._scope) if names else 0)
        return names


class ImportedNames(Names):
    """The names of a file, and with a *folder* those that it imports from the files there."""

    def __init__(self, tree: ast.Module, folder: Folder | None = None, path: Path = Path()) -> None:
        super().__init__(tree)
        self._folder = folder
        place = path.relative_to(folder.given) if folder else path
        self._places = {id(tree): place}  # by the id of a tree
        self._shown: dict[int, str] = {}  # the other files, as a message may name them
        self._opened: dict[Path, Names | None] = {place: self}
        self._known: dict[tuple[int, str], list[Bound]] = {}  # what each import leads to
        self._refused: set[tuple[int, str]] = set()  # the imports that a limit kept from it
        self._refusals = 0
        self._chain = 0
        self._room = _MAX_NODES_OF_AGENT
        self._shared = folder  # which ``written`` does not take away
        self._work = folder.work if folder else 0  # that is left when this file begins

    @property
    def followed(self) -> bool:
        return len(self._places) > 1

    @property
    def limited(self) -> bool:
        """Whether an import may lead to more: a limit, or a file that was not read, ended it."""
        return bool(self._refused or self._refusals or None in self._opened.values()) or (
            self._folder is not None and any(len(p.parts) > _MAX_FOLDERS + 1 for p in self._opened)
        )

    def close(self) -> None:
        """Count the work, once the agents of the file are read."""
        if self._folder and self.followed:
            self._folder.work -= self._steps

    def _more_seconds(self) -> float:
        if not (self._shared and self.followed):
            return 0
        return (self._steps + self._work - self._shared.work) * _SECONDS_OF_WORK

    def line(self, node: ast.AST) -> int | str:
        """The line of *node*, with the name of its file when it stands in another one."""
        number, tree = getattr(node, "lineno", 1), self._tree(node)
        if tree is self._module:
            return number
        return f"{number} of {self._shown[id(tree)]}"

    def _tree(self, node: ast.AST) -> ast.Module:
        scope = self._scope.get(id(node), self._module)
        while not isinstance(scope, ast.Module):
            scope = self.scope(scope)
        return scope

    # ── Following an import ────────────────────────────────────────

    def _resolved(self, bounds: list[Bound]) -> list[Bound]:
        """*bounds* with what each import of a file of the folder leads to in its place."""
        if not self._folder or all(b.kind != "import" for b in bounds):
            return bounds
        ends = [self._resolve(b) if b.kind == "import" else [b] for b in bounds]
        if ends == [[b] for b in bounds]:
            return bounds
        # the two sides of a try can import the same thing
        return list({(id(b.node), b.kind, b.path): b for end in ends for b in end}.values())

    def _resolve(self, bound: Bound) -> list[Bound]:
        key = id(bound.node), bound.path
        if key not in self._known:
            if self._chain >= _MAX_CHAIN:
                self._refused.add(key)
                return [bound]
            self._known[key], before = [bound], self._refusals  # where a circle ends
            self._chain += 1
            try:
                self._known[key] = self._target(bound) or [bound]
                if self._known[key] == [bound] and self._refusals > before:
                    self._refused.add(key)
            finally:
                self._chain -= 1
        return self._known[key]

    def _target(self, bound: Bound) -> list[Bound]:
        node, path = bound.node, bound.path
        file = self._places[id(self._tree(node))]
        # a library that is known stays what it is, so that no file can hide it
        if len(path) > MAX_PATH or _is_known(node, path):
            return []
        if isinstance(node, ast.Import):
            module = self._module_at(file, 0, path)
            return [Bound("definition", module)] if module else []
        if not isinstance(node, ast.ImportFrom):
            return []
        name = path.rpartition(".")[2]
        module = self._module_at(file, node.level, node.module or "")
        if module and (held := [b for b in self._held(module, name) if b != bound]):
            return [*held, bound] if self._is_set(name) else held
        module = self._module_at(file, node.level, f"{node.module or ''}.{name}".strip("."))
        return [Bound("definition", module)] if module else []

    def doubt(self, bound: Bound, parts: list[str]) -> str | None:
        """Why the import *bound*, used as *parts*, may be more than its name says."""
        node, path, after = bound.node, bound.path, parts[1 + bound.passed :]
        if (id(node), path) in self._refused:
            return "it is imported from more files than one audit follows"
        if not self._folder or not _is_known(node, path):
            return None
        module, name = path, after[0] if after else ""
        if isinstance(node, ast.ImportFrom):
            module, _, name = path.rpartition(".")
        tree = self._module_at(self._places[id(self._tree(node))], 0, module)
        if tree is None or not self._places[id(tree)].suffix:  # a folder is no module yet
            return None
        if name and all(b.path == f"{module}.{name}" for b in self._held(tree, name)):
            return None
        return f"'{(name or module)[:50]}' is also a name in a file of the folder"

    def written(self, node: ast.AST) -> str:
        """``path`` by the import alone, without a look at the file it leads to."""
        folder, self._folder = self._folder, None
        try:
            return self.path(node)
        finally:
            self._folder = folder

    def _module_at(self, file: Path, level: int, module: str) -> ast.Module | None:
        """The tree of the file that *module* is for *file*; an empty one for a folder."""
        if not self._folder:
            return None
        if self._folder.work <= 0:
            self._refusals += 1
            return None
        place = self._folder.find(file, level, module)
        if place is None:
            return None
        if place not in self._opened:
            if self._room <= 0 or self._folder.is_full(place):
                self._refusals += 1
                return None
            self._opened[place] = names = self._folder.open(place)
            if names:  # its nodes are known as those of this file
                self._places[id(names._module)] = place
                self._shown[id(names._module)] = mask(printable(place.as_posix()))[-MAX_NAME:]
                for held in BY_ID:
                    getattr(self, f"_{held}").update(getattr(names, f"_{held}"))
                self._room -= len(names._scope)
                self._folder.work -= len(names._scope)
        found = self._opened[place]
        return found._module if found else None

    def _held(self, module: ast.Module, name: str) -> list[Bound]:
        """What *name* is at the end of *module*."""
        bounds = self._bound.get((id(module), name), [])
        self.spend(1 + len(bounds))
        return self._resolved(self._live(bounds, None, {id(module.body)}))

    # ── The lookups of a file, over its border ─────────────────────

    def member(self, owner: ast.ClassDef | ast.Module, name: str, depth: int = 0) -> list[Bound]:
        if not isinstance(owner, ast.Module):
            return self._resolved(super().member(owner, name, depth))
        held, place = self._held(owner, name), self._places[id(owner)]
        init = place if place.suffix else place / "__init__.py"
        if not held and init.name == "__init__.py" and (module := self._module_at(init, 1, name)):
            held = [Bound("definition", module)]
        if not held or self._is_set(name):
            known = init.parent.name if init.name == "__init__.py" else init.stem
            held = [*held, Bound("import", owner, f".{known}.{name}")]
        return held

    def _near(self, node: ast.AST, name: str, here: bool) -> list[Bound]:
        return self._resolved(super()._near(node, name, here))

    def find(self, node: ast.AST, parts: list[str], *, here: bool = True) -> list[Bound]:
        """As in one file, but a module is passed: ``tools.search`` gives the function."""
        bounds = super().find(node, parts, here=here)
        for passed, part in enumerate(parts[2 if self._owner(node, parts) else 1 :], 1):
            if not any(map(_is_module, bounds)):
                break
            ends = [(b, self.member(b.node, part) if _is_module(b) else None) for b in bounds]  # type: ignore[arg-type]
            bounds = [
                one._replace(passed=passed) if held is not None else one
                for b, held in ends
                for one in ([b] if held is None else held)
            ]
        return bounds

    def is_module(self, node: ast.AST) -> bool:
        return self.followed and any(map(_is_module, self.origins(node)))

    def is_patched(self, node: ast.AST, name: str) -> bool:
        return name in self.patched or (self._tree(node) is not self._module and self._is_set(name))

    def _is_set(self, name: str) -> bool:
        """Whether a file that was opened sets the attribute *name* of some object."""
        return any(name in one.patched for one in self._opened.values() if one)


def _is_known(node: ast.AST, path: str) -> bool:
    """Whether *node* imports from a library that the reader of tools knows, by its first name."""
    if not isinstance(node, ast.Import | ast.ImportFrom) or getattr(node, "level", None):
        return False
    if path.startswith("agents.") and path.count(".") > 1:
        return False  # the OpenAI SDK, but many call their own folder agents too
    root = path.partition(".")[0]
    return bool(_KNOWN.fullmatch(root) or _is_library(root) or _effect(root) or _effect(path))


def _is_module(bound: Bound) -> bool:
    return bound.kind == "definition" and isinstance(bound.node, ast.Module)
