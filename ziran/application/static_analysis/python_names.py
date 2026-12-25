"""What is left of a Python file for a name check, once harmless text is taken away.

Every identifier and every text counts, except what the syntax tree shows to be harmless:
comments, docstrings, imports alone, type annotations, prose, and the word "terminal" as data.
A new exception needs a reason in spec 229 and a test. The file is untrusted: it is parsed,
never imported or run.
"""

from __future__ import annotations

import ast
import functools
import io
import re
import tokenize
import warnings
from collections import defaultdict
from typing import NamedTuple

MAX_SOURCE = 262_144  # bytes; Python 3.11 and 3.12 parse a long f-string in quadratic time
_MAX_NAMES = 16 * MAX_SOURCE  # characters; an alias can make a small file name a lot
# "Bash(git status:*)" is one tool, in spite of its space.
_PERMISSION = re.compile(r"[\w.-]+\([^()]*\)")
# The one word of the patterns that is ordinary English.
_TERMINAL = re.compile(r"(?i)\W*terminals?\W*")
_TERMINAL_WORD = re.compile(r"(?i)\bterminals?\b")
# A call, variable, argument or key with such a name names tools: "terminal" and titles count there.
_NAMES_TOOLS = re.compile(r"(?i)(?<!func)(?<!iter)tool(?!tip|bar)|function|regist")
_LISTS_TOOLS = re.compile(r"(?i)(?:tools|tool_names?)$")  # a function that returns them
_DESCRIBES = re.compile(r"(?i)description")
_PLAIN_TYPES = ("str", "int", "float", "bool")
_SCHEMA_KEYS = ("parameters", "input_schema", "inputSchema")
# Calls that may run the text they get.
_RUNS = re.compile(r"(?i)(?:^|_)(?:run|exec|eval|p?spawn|popen|shell|system|command|cmd|sudo|send)")
_COMMAND = re.compile(r"(?i)(?:command|cmd)s?$")  # what holds text to run


class _Place(NamedTuple):
    typed: bool = False  # in an annotation
    names_tools: bool = False
    tool_class: bool = False
    runs: bool = False  # in the arguments of a call that may run text
    targets: frozenset[str] = frozenset()  # the variables the value goes to


_Below = list[tuple[ast.AST, _Place]]


# The parser of Python joins a dotted import part by part: 256 KiB of them take gigabytes. A part
# is all that is no blank or sign, since a name can hold an accent that is a character of its own.
_IMPORT_LINE = re.compile(r"(?m)(?:^|[;:])[ \t\f]*+(?:from|import)\b(?:\\\n|[^\n;#()'\"])*+")
_DOTTED_NAME = re.compile(r"[^\s\\.,]++(?:[\s\\]*+\.[\s\\]*+[^\s\\.,]++)*+")
_USUAL_CODEC = re.compile(r"utf-8(?:-sig)?|ascii|iso-?8859-\d+|(?:cp|windows-)125\d")


class Parsed(NamedTuple):
    tree: ast.Module | None  # None when the file is too large or cannot be read as Python 3
    cut: bool = False  # a limit kept a part of the file from being read
    lines: tuple[tuple[int, str], ...] = ()  # that hold a shortened import, with their number


@functools.lru_cache(maxsize=1)  # two passes read the tree of a file, and neither changes it
def parse_python(source: bytes) -> Parsed:
    """The tree of a file. A dotted import of 500 parts or more loses those in its middle."""
    if len(source) > MAX_SOURCE:
        return Parsed(None, cut=True)
    try:
        text = decode_python(source)
        # "raise error from a.b" has no import after its from
        short = _IMPORT_LINE.sub(
            lambda m: _DOTTED_NAME.sub(_shorten, m[0]) if "import" in m[0] else m[0], text
        )
        lines = enumerate(zip(text.split("\n"), short.split("\n"), strict=True), 1)
        changed = tuple((n, line) for n, (line, now) in lines if line is not now and line != now)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return Parsed(ast.parse(short), bool(changed), changed)
    except (MemoryError, RecursionError):
        return Parsed(None, cut=True)
    except Exception:  # whatever a hostile file provokes, it must not end the audit
        return Parsed(None)


def decode_python(source: bytes, errors: str = "strict") -> str:
    """The text of a file in the encoding it names, as Python reads it.

    No pattern gets the text of a file any other way. Some encodings take quadratic time, so a file
    over the limit is read in a usual one only.
    """
    # detect_encoding refuses a first line that is not UTF-8, which Python accepts
    head = re.sub(rb"[\x80-\xff]", b"?", b"".join(source.splitlines(keepends=True)[:2]))
    encoding, _ = tokenize.detect_encoding(io.BytesIO(head).readline)
    if len(source) > MAX_SOURCE and not _USUAL_CODEC.fullmatch(encoding.lower()):
        raise MemoryError(f"a large file in {encoding[:50]}")
    text = source.removeprefix(b"\xef\xbb\xbf").decode(encoding, errors)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _shorten(name: re.Match[str]) -> str:
    parts = name[0].split(".")
    if len(parts) < 500:
        return name[0]
    start, end = ".".join(parts[:200]), ".".join(parts[-200:])
    gone = name[0].count("\n") - start.count("\n") - end.count("\n")
    return start + " \\\n" * gone + "." + end  # the lines keep their numbers


def read_python(source: bytes) -> tuple[dict[int, list[str]], bool] | None:
    """The texts a name check searches, by line, and whether the file holds tests.

    A call and a definition read as ``name(``, and imports are written in full: ``run()`` after
    ``from subprocess import run`` gives ``subprocess.run(`` too. None when the file is too large
    or cannot be read as Python 3.
    """
    tree, _, shortened = parse_python(source)
    if tree is None:
        return None
    try:
        reader = _Reader(tree, len(source.splitlines()))
        reader.read(tree)
        for number, line in shortened:  # what was taken out is searched as text
            reader._add(number, line)
    except Exception:  # whatever a hostile file provokes, it must not end the audit
        return None
    return reader.names, reader.has_tests


class _Reader:
    def __init__(self, tree: ast.Module, last_line: int) -> None:
        self.names: defaultdict[int, list[str]] = defaultdict(list)
        self.has_tests = False
        self._last_line = last_line
        self._size = 0
        self._imports: defaultdict[str, set[str]] = defaultdict(set)
        self._prose: list[tuple[int, str, frozenset[str]]] = []
        self._run: set[str] = set()  # the variables handed to a call that may run text
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                module = f"{node.module or ''}." if isinstance(node, ast.ImportFrom) else ""
                for alias in node.names:
                    if alias.asname or module:
                        self._count(module + alias.name)
                        self._imports[alias.asname or alias.name].add(module + alias.name)
                    root = (module + alias.name).partition(".")[0]
                    self.has_tests |= root in ("pytest", "unittest")
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                self.has_tests |= node.name.startswith("test_")
            elif isinstance(node, ast.ClassDef):
                self.has_tests |= node.name.startswith("Test")

    def _count(self, text: str) -> None:
        self._size += len(text)
        if self._size > _MAX_NAMES:
            raise MemoryError

    def _add(self, line: int, text: str) -> None:
        self._count(text)
        # an encoding such as UTF-7 can hold lines that the bytes do not show
        self.names[min(line, self._last_line)].append(text)

    def _add_name(self, line: int, name: str, *, imported: bool) -> None:
        self._add(line, name)
        root = re.split(r"[.(]", name, maxsplit=1)[0]
        for full in self._imports.get(root, ()) if imported else ():
            self._add(line, full + name[len(root) :])

    def _add_text(self, line: int, text: str, place: _Place) -> None:
        text = text.strip()
        parts = [text] if _PERMISSION.fullmatch(text) else [p.strip() for p in text.split(",")]
        if all(_PERMISSION.fullmatch(p) or len(p.split()) < 2 for p in parts):
            for part in parts:
                if place.names_tools or not _TERMINAL.fullmatch(part):
                    self._add(line, part)
        elif place.runs or place.names_tools:
            self._add(line, _TERMINAL_WORD.sub("", text))
        elif place.targets:
            self._prose.append((line, text, place.targets))

    def read(self, tree: ast.Module) -> None:
        # a stack of its own, so that deep code cannot exhaust Python's
        stack: list[tuple[ast.AST, _Place]] = [(tree, _Place())]
        while stack:
            node, place = stack.pop()
            stack += self._visit(node, place)
        for line, text, targets in self._prose:
            if not self._run.isdisjoint(targets):
                self._add(line, _TERMINAL_WORD.sub("", text))

    def _visit(self, node: ast.AST, place: _Place) -> _Below:
        """Add the names of *node* itself; return the nodes below it that are still to visit."""
        below: _Below = []
        match node:
            case ast.Import() | ast.Expr(value=ast.Constant()):
                return []
            case ast.ImportFrom():
                if node.names[0].name == "*":  # the uses cannot be told apart
                    self._add(node.lineno, node.module or "")
                return []
            case ast.Constant(value=str() | bytes() as value):
                if not place.typed:
                    text = value if isinstance(value, str) else value.decode("latin-1")
                    self._add_text(node.lineno, text, place)
                return []
            case ast.JoinedStr():
                fixed = [v.value if isinstance(v, ast.Constant) else "{}" for v in node.values]
                if not place.typed:
                    self._add_text(node.lineno, "".join(map(str, fixed)), place)
                return [(v, place) for v in node.values if not isinstance(v, ast.Constant)]
            case ast.Name() | ast.Attribute():
                return self._visit_name(node, place)
            case ast.Call():
                return self._visit_call(node, place)
            case ast.Dict():
                return self._visit_dict(node, place)
            case ast.Assign() | ast.AugAssign() | ast.AnnAssign() | ast.NamedExpr():
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if isinstance(node, ast.AnnAssign) and _is_data(node.target, node.annotation):
                    if isinstance(node.target, ast.Attribute):
                        below.append((node.target.value, place))
                else:
                    below += [(t, place) for t in targets]
                if isinstance(node, ast.AnnAssign):
                    below.append((node.annotation, place._replace(typed=True)))
                if node.value:
                    below.append((node.value, _named(place, *_labels(*targets))))
                return below
            case ast.arg():
                if not _is_data(node, node.annotation):
                    self._add(node.lineno, node.arg)
                return [(node.annotation, place._replace(typed=True))] if node.annotation else []
            case ast.keyword():
                # Flight(terminal="B") is data, Agent(terminal=True) switches one on
                given = node.value.value if isinstance(node.value, ast.Constant) else None
                plain = isinstance(given, str | int | float) and not isinstance(given, bool)
                if not (plain and _TERMINAL.fullmatch(node.arg or "")):
                    self._add(node.lineno, node.arg or "")
                return [(node.value, _named(place, node.arg or "", target=False))]
            case ast.arguments():
                positional = [*node.posonlyargs, *node.args]
                args = [*positional, *node.kwonlyargs, node.vararg, node.kwarg]
                pairs = [
                    *zip(positional[::-1], node.defaults[::-1], strict=False),
                    *zip(node.kwonlyargs, node.kw_defaults, strict=True),
                ]
                return [(a, place) for a in args if a] + [
                    (default, _named(place, a.arg)) for a, default in pairs if default
                ]
            case ast.Subscript():
                key = _named(place, *_labels(node.value), target=False)
                return [(node.value, place), (node.slice, key)]
            case ast.Compare():
                sides = [node.left, *node.comparators]
                either = _named(place, *_labels(*sides), target=False)
                return [(side, either) for side in sides]
            case ast.Match():
                pattern = _named(place, *_labels(node.subject), target=False)
                for case in node.cases:
                    below += [(case.pattern, pattern), *((s, place) for s in case.body)]
                    below += [(case.guard, place)] if case.guard else []
                return [(node.subject, place), *below]
            case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef():
                return self._visit_definition(node, place)
        for field, value in ast.iter_fields(node):
            inner = place._replace(typed=place.typed or field == "annotation")
            if isinstance(node, ast.For | ast.AsyncFor | ast.comprehension) and field == "iter":
                inner = _named(place, *_labels(node.target))
            for item in value if isinstance(value, list) else [value]:
                if isinstance(item, ast.AST):
                    below.append((item, inner))
                elif isinstance(item, str) and field != "type_comment":
                    self._add(getattr(node, "lineno", 1), item)
        return below

    def _visit_name(self, node: ast.Name | ast.Attribute, place: _Place) -> _Below:
        base, parts = _dotted(node)
        if place.runs:
            self._run.update(parts)
        if not place.typed:
            if isinstance(node.ctx, ast.Load) and not place.names_tools:
                kept = 0 if base else 1  # flight.terminal is data, a variable of its own is not
                parts[kept:] = [p for p in parts[kept:] if not _TERMINAL.fullmatch(p)]
            name = ".".join(parts)
            if name in ("eval", "exec") and isinstance(node.ctx, ast.Load):  # Tool(func=exec)
                name += "("
            self._add_name(node.end_lineno or node.lineno, name, imported=base is None)
        return [(base, place)] if base else []

    def _visit_call(self, node: ast.Call, place: _Place) -> _Below:
        base, parts = _dotted(node.func)
        if place.runs:
            self._run.update(parts)
        name = ".".join(parts)
        if name:
            line = node.func.end_lineno or node.lineno
            self._add_name(line, f"{name}(", imported=base is None)
        # Agent(instructions="...") makes an object: running that does not run its text
        makes_object = bool(name) and parts[-1][:1].isupper() and parts[-1] != "Popen"
        inside = place._replace(
            typed=False,  # Annotated[str, Depends(run_command)] hands the function on
            names_tools=place.names_tools or bool(_NAMES_TOOLS.search(name)),
            runs=not makes_object and (place.runs or bool(name and _RUNS.search(parts[-1]))),
            targets=frozenset() if makes_object else place.targets,
        )
        below: _Below = [(a, inside) for a in (*node.args, *node.keywords)]
        if base:
            below.append((base, place._replace(typed=False)))
        return below

    def _visit_dict(self, node: ast.Dict, place: _Place) -> _Below:
        labels = [
            k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else ""
            for k in node.keys
        ]
        if not set(labels).isdisjoint(_SCHEMA_KEYS):
            place = place._replace(names_tools=True)
        below: _Below = []
        for key, label, value in zip(node.keys, labels, node.values, strict=True):
            if key:
                below.append((key, place))
            if label in _SCHEMA_KEYS:  # the arguments of a tool are data again
                below.append((value, place._replace(names_tools=False)))
            else:
                below.append((value, _named(place, label, target=False)))
        return below

    def _visit_definition(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef, place: _Place
    ) -> _Below:
        self._add(node.lineno, f"{node.name}(")
        below: _Below = [(d, place) for d in node.decorator_list]
        body = _Place(tool_class=place.tool_class)
        if isinstance(node, ast.ClassDef):
            below += [(b, place) for b in (*node.bases, *node.keywords)]
            title = " ".join((node.name, *_labels(*node.bases)))
            body = _Place(tool_class=place.tool_class or bool(_NAMES_TOOLS.search(title)))
        else:
            below.append((node.args, body))
            if node.returns:
                below.append((node.returns, _Place(typed=True)))
            names_tools = place.tool_class and node.name.endswith("name")
            if names_tools or _LISTS_TOOLS.search(node.name):
                body = body._replace(names_tools=True)
        for parameter in getattr(node, "type_params", ()):
            below.append((parameter, _Place(typed=True)))
        return below + [(statement, body) for statement in node.body]


def _named(place: _Place, *labels: str, target: bool = True) -> _Place:
    """The place of a value that goes by *labels*: a variable, an argument or a key."""
    names_tools = place.names_tools or any(
        _NAMES_TOOLS.search(label) or (place.tool_class and label.endswith("name"))
        for label in labels
    )
    if any(map(_DESCRIBES.search, labels)):
        names_tools = False
    runs = place.runs or any(map(_COMMAND.search, labels))
    targets = frozenset(label.rpartition(".")[2] for label in labels) if target else place.targets
    return place._replace(names_tools=names_tools, runs=runs, targets=targets)


def _is_data(node: ast.AST, annotation: ast.expr | None) -> bool:
    """Whether *node* is a parameter, variable or field called ``terminal`` with a plain type."""
    name = node.arg if isinstance(node, ast.arg) else _dotted(node)[1][-1:]
    if not _TERMINAL.fullmatch("".join(name)):
        return False
    types = [annotation] if annotation else []
    while types:
        match types.pop():
            case ast.Name(id=plain) if plain in _PLAIN_TYPES:
                pass
            case ast.Constant(value=None):
                pass
            case ast.BinOp(left=left, op=ast.BitOr(), right=right):
                types += [left, right]
            case ast.Subscript(value=outer, slice=inner):
                kind = _dotted(outer)[1][-1:]
                if kind in (["Optional"], ["Union"]):
                    types += inner.elts if isinstance(inner, ast.Tuple) else [inner]
                elif kind != ["Literal"]:
                    return False
            case _:
                return False
    return True


def _labels(*nodes: ast.expr) -> list[str]:
    """``a.b`` for ``a.b``, ``a.b[c]`` and ``a.b(c)``; one for each part of a tuple."""
    labels = []
    for whole in nodes:
        for node in whole.elts if isinstance(whole, ast.Tuple | ast.List) else [whole]:
            for _ in range(16):  # each level of a[0][0]... asks again
                if isinstance(node, ast.Subscript | ast.Call):
                    node = node.value if isinstance(node, ast.Subscript) else node.func
            labels.append(".".join(_dotted(node)[1]))
    return labels


def _dotted(node: ast.AST) -> tuple[ast.AST | None, list[str]]:
    """(None, [a, b, c]) for ``a.b.c``, (the expression, [b, c]) for ``f(x).b.c``."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    base: ast.AST | None = node
    if isinstance(node, ast.Name):
        parts.append(node.id)
        base = None
    return base, parts[::-1]
