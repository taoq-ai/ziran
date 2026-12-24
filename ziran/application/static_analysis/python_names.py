"""The names a Python file calls, hands on or defines, read from its syntax tree.

The file is untrusted: it is parsed, never imported or run.
"""

from __future__ import annotations

import ast
import re
import warnings
from collections import defaultdict
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

MAX_SOURCE = 1_048_576  # characters; parsing takes many times the size of the source
_MAX_NAMES = 16 * MAX_SOURCE  # characters; an alias can make a small file name a lot
_BUILTINS = ("eval", "exec", "__import__")
# Calls whose text argument is a program to start or a module to load.
_RUNNER = re.compile(
    r"(?i)(?:^|[._])(?:exec[lv]\w*|exec_(?:run|command|create)|p?spawn\w*|popen|shell|import_module)$"
)
# Calls that make a tool, and so whose text argument can be the name of one.
_TOOL_MAKER = re.compile(r"(?:^|\.)(?:tool|function_tool|load_tools|\w*Tool(?:\.from_\w+)?)$")
_TOOL_NAME = re.compile(r"[\w.-]+")
# A variable, an argument or a key that holds tools or their names: tools, allowed_tools.
_TOOL_VARIABLE = re.compile(r"(?i)(?:^|[._])tools?(?:_names?)?$")
_NAME_KEYS = ("name", "type", "name_override")
_TYPE_FIELDS = ("annotation", "returns", "type")


def parse_python(source: str) -> ast.Module | None:
    """The tree of *source*, or None when it is too large or not valid Python 3."""
    if len(source) > MAX_SOURCE:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(source.removeprefix("\ufeff"))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def used_names(tree: ast.Module) -> dict[int, list[str]] | None:
    """Texts per line: ``name(`` for a call, a definition and a function handed on by name,
    ``object.name`` for an attribute, and the names tools get as text.

    Names of imports are written in full: ``run()`` after ``from subprocess import run`` gives
    ``subprocess.run(`` too. None when the names of the file would take too much memory.
    """
    imports: defaultdict[str, set[str]] = defaultdict(set)
    functions = set(_BUILTINS)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            module = f"{node.module or ''}." if isinstance(node, ast.ImportFrom) else ""
            for alias in node.names:
                bound = alias.asname or alias.name.partition(".")[0]
                imports[bound].add(module + alias.name if alias.asname or module else bound)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            functions.add(node.name)
    functions |= imports.keys()

    names: defaultdict[int, list[str]] = defaultdict(list)
    size = 0
    for line, text, in_full in _uses(tree, functions):
        first, dot, rest = text.partition(".")
        bare = first.removesuffix("(")
        full = imports.get(bare, ()) if in_full else ()
        for name in (text, *(target + first[len(bare) :] + dot + rest for target in full)):
            size += len(name)
            if size > _MAX_NAMES:
                return None
            names[line].append(name)
    return names


def _uses(tree: ast.Module, functions: set[str]) -> Iterator[tuple[int, str, bool]]:
    """(line, text, whether its first part can be an import) for each use of a name."""
    stack: list[tuple[ast.AST, bool]] = [(tree, False)]  # (node, inside a type)
    while stack:
        node, typed = stack.pop()
        if isinstance(node, ast.Call):
            base, name = _dotted(node.func)
            if name:
                yield node.func.end_lineno or node.lineno, f"{name}(", base is None
            # not typed: Annotated[str, Depends(run_command)] hands the function on
            stack += [(child, False) for child in (*node.args, *node.keywords)]
            if base is not None:
                stack.append((base, False))
            yield from _named_tools(node, name)
            continue
        if isinstance(node, ast.Name | ast.Attribute):
            base, name = _dotted(node)
            if base is not None:
                stack.append((base, typed))
            line = node.end_lineno or node.lineno
            if typed or not isinstance(node.ctx, ast.Load):
                continue
            if isinstance(node, ast.Name):
                if name in functions:
                    yield line, f"{name}(", not name.isupper()  # from subprocess import PIPE
            elif not node.attr.isupper():  # subprocess.PIPE is a value
                root, _, rest = name.partition(".")
                imported = base is None and root in functions
                yield line, name if imported or base is not None else rest, imported
            continue
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            yield node.lineno, f"{node.name}(", False
        elif isinstance(node, ast.ImportFrom) and node.names[0].name == "*":
            yield node.lineno, node.module or "", False  # its functions cannot be told apart
        yield from _named_tools(node, "")
        for field, value in ast.iter_fields(node):
            children = value if isinstance(value, list) else [value]
            in_type = typed or field in _TYPE_FIELDS
            stack += [(child, in_type) for child in children if isinstance(child, ast.AST)]


def _dotted(node: ast.expr) -> tuple[ast.expr | None, str]:
    """(None, ``a.b.c``) for a plain name, (the expression, ``b.c``) for ``f(x).b.c``."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    base: ast.expr | None = node
    if isinstance(node, ast.Name):
        parts.append(node.id)
        base = None
    return base, ".".join(reversed(parts))


def _makes_tool(node: ast.expr) -> bool:
    if isinstance(node, ast.Call):
        return bool(_TOOL_MAKER.search(_dotted(node.func)[1]))
    return isinstance(node, ast.Lambda)


def _named_tools(node: ast.AST, called: str) -> Iterator[tuple[int, str, bool]]:
    """Text that names a tool, and the text a runner is told to start."""
    values: list[ast.expr | None] = []
    if isinstance(node, ast.Call):
        if _RUNNER.search(called):
            for text in _texts([*node.args, *(k.value for k in node.keywords)]):
                yield text.lineno, str(text.value), False
        maker = _TOOL_MAKER.search(called)
        values += node.args if maker else ()
        values += [
            k.value
            for k in node.keywords
            if _TOOL_VARIABLE.search(k.arg or "") or (maker and k.arg in _NAME_KEYS)
        ]
    elif isinstance(node, ast.Assign | ast.AnnAssign):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if any(_TOOL_VARIABLE.search(_dotted(t)[1]) for t in targets):
            values.append(node.value)
        elif node.value and _makes_tool(node.value):
            for t in targets:
                if isinstance(t, ast.Name):
                    yield t.lineno, f"{t.id}(", False
    elif isinstance(node, ast.Dict):
        fields = {
            k.value: v
            for k, v in zip(node.keys, node.values, strict=True)
            if isinstance(k, ast.Constant)
        }
        if not fields.keys().isdisjoint(("parameters", "input_schema", "inputSchema")):
            values.append(fields.get("name"))
        values += [v for k, v in fields.items() if _TOOL_VARIABLE.search(str(k))]
    elif isinstance(node, ast.ClassDef) and any("Tool" in _dotted(b)[1] for b in node.bases):
        for item in node.body:
            if isinstance(item, ast.Assign | ast.AnnAssign):
                target = item.targets[0] if isinstance(item, ast.Assign) else item.target
                if _dotted(target)[1] == "name":
                    values.append(item.value)
    for text in _texts(values):
        if _TOOL_NAME.fullmatch(str(text.value)):
            yield text.lineno, str(text.value), False


def _texts(values: list[ast.expr | None]) -> Iterator[ast.Constant]:
    """The text in *values*, in lists and joined text, and under the name keys of a dict."""
    stack = list(values)
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                yield node
        elif isinstance(node, ast.List | ast.Tuple | ast.Set):
            stack += node.elts
        elif isinstance(node, ast.JoinedStr):
            stack += node.values
        elif isinstance(node, ast.BinOp):
            stack += [node.left, node.right]
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if isinstance(key, ast.Constant) and (
                    key.value == "function"
                    or (key.value in _NAME_KEYS and isinstance(value, ast.Constant))
                ):
                    stack.append(value)
