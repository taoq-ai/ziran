"""What each name of a Python file stands for where it is used, from the syntax tree (spec 229).

The file is untrusted. A pattern or a message gets a name only through ``Names.name``, which cuts a
long one and says so, and what a value can be is followed in one place, ``Names.origins``. What it
cannot explain comes back as such, so that the caller reports it.
"""

from __future__ import annotations

import ast
import builtins
import re
import time
from collections import defaultdict
from typing import TYPE_CHECKING, Literal, NamedTuple

from ziran.application.static_analysis.python_names import _dotted

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

MAX_NAME = 200  # characters; the providers of models allow 64 for a tool
BY_ID = ("scope", "block", "outer", "loops", "tried", "across", "fork", "jumped", "leaves", "bound")
MAX_PATH = 500  # of an imported name in full
_MAX_STEPS = 300_000  # names and values looked at for one agent
_MAX_STEPS_OF_FILE = 2_000_000
_MAX_SECONDS = 10  # for one file, since not every loop below counts its steps
_MAX_VISITS = 8  # of one value on the way to its ends: node = node.left if small else node.right
_NOWHERE = -1  # the block of what another function sets, which can happen at any time

When = frozenset[tuple[int, int]]  # each an if, a match or another choice, and its side
AGAIN = (0, 0)  # in a ``When``: from another run, in which each if can go the other way
Function = ast.FunctionDef | ast.AsyncFunctionDef
Comprehension = ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
_Scope = ast.Module | Function | ast.Lambda | ast.ClassDef | Comprehension
_Gives = ast.Return | ast.Yield | ast.YieldFrom
_Loop = ast.For | ast.AsyncFor | ast.While

DATA_METHODS = {m for kind in (str, bytes, list, dict, set, tuple, int, float) for m in dir(kind)}
_PLAIN_TYPE = re.compile(
    "str|bytes|int|float|bool|list|dict|set|tuple|List|Dict|Literal|date|datetime"
)
_HOLDS_ANYTHING = ("list", "dict", "set", "tuple", "List", "Dict")  # without a type in brackets
# What gives back what it gets, a part of it, or a thing that holds it.
_HANDS_BACK = re.compile(
    r"""list|tuple|set|frozenset|dict|sorted|reversed|filter|iter|next|zip|enumerate|getattr|min|max|sum
    |aiter|anext | (?:copy|itertools|functools|contextlib|types|heapq|weakref|dataclasses)\.[\w.]+
    | collections\.(?!Counter)[\w.]+ | typing\.cast | (?:random|secrets)\.(?:choices?|sample)
    | asyncio\.(?:run|gather|wait|wait_for|shield|create_task|ensure_future|as_completed)
    | langchain_core\.runnables\.[\w.]+""",
    re.VERBOSE,
)
# What gives back the result of a function it gets, by the place of that function.
_RUNS_FOR_RESULT = {
    **dict.fromkeys(("map", "to_thread", "run_sync", "submit", "create_task"), 0),
    "run_in_executor": 1,
}


# "copy" adds to a new list, as in tools = tools + [x], and "set" gives a key its one value
_How = Literal["", "copy", "set"]


class Bound(NamedTuple):
    #: "added": put into the list or dict that the name stands for
    kind: Literal["value", "added", "import", "definition", "parameter"]
    node: ast.AST
    path: str = ""  # of an import, in full
    at: tuple[int, int] = (0, 0)  # the place from which on it holds
    block: int = _NOWHERE  # the statements it stands in
    loop: int = 0  # that gives it another value in each turn
    passed: int = 0  # the modules between the name that was looked up and this one
    how: _How = ""


class _TooLargeError(Exception):
    pass


class Names:
    def __init__(self, tree: ast.Module) -> None:
        self.calls: list[ast.Call] = []
        self.cut = False  # a name was longer than the limit
        self.patched: set[str] = set()  # attributes that are set from outside: api.post = other
        self._steps = self._steps_of_agent = 0
        self._end = time.monotonic() + _MAX_SECONDS
        # by the id of a node or of a list of statements; the tree keeps the ids alive
        self._scope: dict[int, _Scope] = {}
        self._block: dict[int, int] = {}
        self._outer: dict[int, int] = {}  # the block around a block
        self._loops: set[int] = set()  # blocks that run again
        self._tried: set[int] = set()  # those that an error can end
        self._across: dict[int, int] = {}  # the other side of an if
        self._in_function: set[int] = set()  # blocks that only an if or a loop is around in one
        self._leaves: set[int] = set()  # those with a return: nothing runs after it
        self._jumped: set[int] = set()  # those that a break or a continue can leave before
        self._fork: dict[int, int] = {}  # the if or match of a block; 0: it can run again
        self._bound: defaultdict[tuple[int, str], list[Bound]] = defaultdict(list)
        self._variable: dict[int, str] = {}  # that each value goes to
        self._renamed: dict[str, str] = {}  # from langchain.agents import create_agent as make
        self._global: dict[tuple[int, str], _Scope] = {}
        self._fields: defaultdict[str, list[ast.AST]] = defaultdict(list)  # agent.tools = [...]
        self._module = tree
        self._now = _NOWHERE  # the block that is read
        self._added: list[tuple[ast.AST, list[str], ast.expr, _How]] = []
        stack: list[tuple[ast.AST, _Scope, int]] = [(tree, tree, _NOWHERE)]
        around: dict[int, tuple[_Scope, int]] = {}
        while stack:
            node, scope, block = stack.pop()
            scope, block = around.pop(id(node), (scope, block))
            self._scope[id(node)], self._block[id(node)] = scope, block
            self._now = block
            self._bind(node, scope)
            around |= {id(one): (scope, block) for one in _evaluated_outside(node)}
            inner = node if isinstance(node, _Scope) else scope
            if isinstance(node, ast.If):
                self._fork |= {id(node.body): id(node), id(node.orelse): id(node)}
                self._across |= {id(node.body): id(node.orelse), id(node.orelse): id(node.body)}
            elif isinstance(node, ast.Match):
                self._fork |= {id(case.body): id(node) for case in node.cases}
            elif isinstance(node, _Loop | Function):
                self._fork[id(node.body)] = 0
            below: list[tuple[ast.AST, _Scope, int]] = []
            for value in (v for _, v in ast.iter_fields(node)):
                inside = block
                if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                    skips = isinstance(node, ast.With) and any(
                        _dotted(getattr(one.context_expr, "func", one))[1][-1:] == ["suppress"]
                        for one in node.items
                    )
                    if skips or not isinstance(node, ast.With | ast.AsyncWith):  # these always run
                        inside = id(value)
                        self._outer[inside] = block
                        if isinstance(node, Function) or (
                            block in self._in_function
                            and isinstance(node, ast.If | ast.match_case | _Loop)
                        ):
                            self._in_function.add(inside)
                    if isinstance(node, _Loop) and value is node.body:
                        self._loops.add(inside)
                    if skips or (isinstance(node, ast.Try | ast.TryStar) and value is node.body):
                        self._tried.add(inside)
                values = value if isinstance(value, list) else [value]
                below += [(one, inner, inside) for one in values if isinstance(one, ast.AST)]
            stack += below[::-1]  # so that the first statement is the first one read
        self._add_all()

    # ── What stands where ──────────────────────────────────────────

    def _put(self, scope: _Scope, name: str, bound: Bound) -> None:
        self._bound[id(scope), name[:MAX_NAME]].append(bound)

    def _bind(self, node: ast.AST, scope: _Scope) -> None:
        def bind(name: str, kind: Literal["import", "definition", "parameter"], path: str) -> None:
            at = (0, 0) if isinstance(node, ast.arg) else _end(node)
            # one more than the limit, so that ``full`` can tell
            self._put(scope, name, Bound(kind, node, path[: MAX_PATH + 1], at, block))

        block = self._now
        match node:
            case ast.Import():
                for alias in node.names:
                    root = alias.name.partition(".")[0]
                    bind(alias.asname or root, "import", alias.name if alias.asname else root)
            case ast.ImportFrom():
                for alias in node.names:
                    module = "." * node.level + (node.module or "")
                    if alias.asname:
                        self._renamed[alias.asname[:MAX_NAME]] = alias.name[: MAX_NAME + 1]
                    bind(alias.asname or alias.name, "import", f"{module}.{alias.name}")
            case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef():
                # @x.setter and @overload say more of the same name
                if not any(
                    _dotted(d)[1][-1:] in (["setter"], ["deleter"], ["overload"])
                    for d in node.decorator_list
                ):
                    bind(node.name, "definition", "")
            case ast.arg():
                bind(node.arg, "parameter", "")
            case ast.AnnAssign(target=ast.Name() as target) if _is_open(node.value):
                bind(target.id, "parameter", "")  # filled from outside
            case ast.Global():
                self._global |= {(id(scope), name): self._module for name in node.names}
            case ast.Nonlocal():
                self._global |= {(id(scope), n): self._home(scope, n)[0] for n in node.names}
            case ast.Assign():
                for one in node.targets:
                    self._assign(one, node.value, scope, node)
            case ast.AnnAssign(value=ast.AST()) | ast.NamedExpr():
                while isinstance(scope, Comprehension):
                    scope = self.scope(scope)
                self._assign(node.target, node.value, scope, node)  # type: ignore[arg-type]
            case ast.withitem(optional_vars=ast.AST() as target):
                self._assign(target, node.context_expr, scope, target)
            case ast.For() | ast.AsyncFor():
                self._assign(node.target, node.iter, scope, node.iter, id(node.body))
            case ast.comprehension():
                self._assign(node.target, node.iter, scope, None, id(scope))
            case ast.ExceptHandler(name=str(name)):
                self._put(scope, name, Bound("value", node, "", _start(node), id(node.body)))
            case ast.MatchAs(name=str(name)) | ast.MatchStar(name=str(name)):
                self._put(scope, name, Bound("value", node))
            case ast.MatchMapping(rest=str(name)):
                self._put(scope, name, Bound("value", node))
            case ast.Break() | ast.Continue():
                while block != _NOWHERE and block not in self._jumped:
                    self._jumped.add(block)  # the body of the loop too: its end can be skipped
                    block = _NOWHERE if block in self._loops else self._outer[block]
            case ast.Return() if block in self._in_function:
                self._leaves.add(block)
            case ast.AugAssign():
                self._add(node, node.target, node.value)
            case ast.Call():
                self.calls.append(node)
                if isinstance(node.func, ast.Attribute):
                    given = node.args[-1:]
                    how: _How = ""
                    if node.func.attr == "update":
                        given += [_under_key(k.arg, k.value) for k in node.keywords]
                        how = "set" if isinstance(node.func.value, ast.Name) else ""
                    elif node.func.attr == "setdefault" and len(node.args) == 2:
                        given = [_under_key(node.args[0], node.args[1])]
                    elif node.func.attr in ("append", "insert", "add", "setdefault"):
                        given = [_list_of(one) for one in given]
                    elif node.func.attr != "extend":
                        given = []
                    for one in given:
                        self._add(node, node.func.value, one, how)

    def _add(self, node: ast.AST, target: ast.AST, value: ast.expr, how: _How = "") -> None:
        while isinstance(target, ast.Subscript | ast.Call):  # KIT["web"].append(send)
            match target:
                case ast.Subscript(on, key) | ast.Call(
                    ast.Attribute(ast.Name() | ast.Attribute() as on, "setdefault"), [key, *_]
                ):
                    target, value = on, _under_key(key, value)
                case _:
                    return
        base, parts = _dotted(target)
        if base is None:
            self._added.append((node, parts, value, how))

    def _add_all(self) -> None:
        """Give each list and dict what is put into it, once every variable is known."""
        changed = {}
        for node, parts, value, how in self._added:
            here, inner = self._scope[id(node)], [value]
            while inner and id(inner[0]) not in self._block:  # what ``_add`` put around a value
                self._scope[id(inner[0])], self._block[id(inner[0])] = here, self._block[id(node)]
                inner = inner[0].values if isinstance(inner[0], ast.Dict) else []
            if _is_field(parts):
                self._fields[".".join(parts)].append(value)
            elif owner := self._owner(node, parts):
                self._put(owner, f"self.{parts[1]}", Bound("added", value))
            else:
                scope, bounds = self._home(here, parts[0])
                block = self._block[id(node)] if scope is here else _NOWHERE
                bounds.append(Bound("added", value, "", _end(node), block, how=how))
                changed[id(bounds)] = bounds
        for bounds in changed.values():
            bounds.sort(key=lambda b: b.at)

    def _assign(
        self, target: ast.AST, value: ast.expr, scope: _Scope, by: ast.AST | None, loop: int = 0
    ) -> None:
        if isinstance(target, ast.Tuple | ast.List):
            same = isinstance(value, ast.Tuple | ast.List) and len(value.elts) == len(target.elts)
            for i, one in enumerate(target.elts):
                part = value.elts[i] if same else value  # type: ignore[attr-defined]
                self._assign(one, part, scope, by, loop)
            return
        if isinstance(target, ast.Starred):
            target = target.value
        if isinstance(target, ast.Subscript):  # TOOLS["read"] = read_note
            below = isinstance(target.value, ast.Subscript)
            self._add(by or target, target, value, "" if below else "set")
            return
        base, parts = _dotted(target)
        if base is not None:
            self.patched.update(parts[-1:])
            return
        name = ".".join(parts)
        self._variable.setdefault(id(value), name)
        if _is_field(parts):
            self._fields[name].append(value)
            self.patched.add(parts[-1])
            return
        block = loop or self._now
        if parts[0] in ("self", "cls") and (owner := self._class_of(scope)):
            scope, name, block = owner, f"self.{parts[-1]}", _NOWHERE
        elif home := self._global.get((id(scope), name)):
            scope, block = home, _NOWHERE
        at = _end(by) if by else (0, 0)
        if (
            block != _NOWHERE
            and not loop
            and (id(scope), name[:MAX_NAME]) in self._bound
            and (more := _added_to(name, value))
        ):
            for one in more:
                self._scope[id(one)], self._block[id(one)] = scope, self._now
                self._put(scope, name, Bound("added", one, "", at, block, how="copy"))
            return
        self._put(scope, name, Bound("value", value, "", at, block, loop))

    def _class_of(self, scope: _Scope) -> ast.ClassDef | None:
        while not isinstance(scope, ast.ClassDef | ast.Module):
            scope = self.scope(scope)
        return scope if isinstance(scope, ast.ClassDef) else None

    def _home(self, scope: _Scope, name: str) -> tuple[_Scope, list[Bound]]:
        """The scope that has *name* for a function in *scope*, with all that it ever stands for."""
        while (id(scope), name[:MAX_NAME]) not in self._bound:
            if isinstance(scope, ast.Module):
                return scope, []
            scope = self.scope(scope)
        return scope, self._bound[id(scope), name[:MAX_NAME]]

    # ── What a name stands for ─────────────────────────────────────

    def scope(self, node: ast.AST) -> _Scope:
        return self._scope[id(node)]

    def around(self, node: ast.AST) -> set[int]:
        """The blocks, the functions and the comprehensions around *node*."""
        found, block = set(), self._block[id(node)]
        while block != _NOWHERE:
            found.add(block)
            block = self._outer[block]
        scope = self.scope(node)
        while not isinstance(scope, ast.Module):
            found.add(id(scope))
            scope = self.scope(scope)
        return found

    def sides(self, node: ast.AST, once: set[int]) -> When:
        """The side that *node* is on of each if and match around it.

        What runs again can take the other side then, unless it is a block of *once*. Then the ifs
        in it say nothing, and ``AGAIN`` stands for them.
        """
        found: dict[int, int] = {}
        block = self._block[id(node)]
        while block != _NOWHERE:
            self.spend()
            if fork := self._fork.get(block):
                found[fork] = block
            elif fork == 0 and block not in once:
                found = dict([AGAIN])
            block = self._outer[block]
        return frozenset(found.items())

    def spend(self, steps: int = 1) -> None:
        self._steps += steps
        self._steps_of_agent += steps
        if (
            self._steps_of_agent > _MAX_STEPS
            or self._steps > _MAX_STEPS_OF_FILE
            or ((now := time.monotonic()) > self._end and now > self._end + self._more_seconds())
        ):
            raise _TooLargeError

    def _more_seconds(self) -> float:
        """What a file may take above its time, asked only when that is over."""
        return 0

    def nodes(self, node: ast.AST) -> Iterator[ast.AST]:
        for one in ast.walk(node):
            self.spend()
            yield one

    def name(self, text: str, limit: int = MAX_NAME) -> str:
        """*text* as a pattern or a message may get it. A longer one marks its agent as cut."""
        self.cut |= len(text) > limit
        return text[:limit]

    def names(self, node: ast.AST) -> tuple[ast.AST | None, list[str]]:
        """``_dotted`` with names that a pattern may get."""
        base, parts = _dotted(node)
        return base, [self.name(part) for part in parts]

    def find(self, node: ast.AST, parts: list[str], *, here: bool = True) -> list[Bound]:
        """What the first of *parts* (``self.x``: the first two) is where *node* stands.

        Without *here* the name is looked up later, as that of a type is.
        """
        owner = self._owner(node, parts)
        self.spend(len(parts))
        return self.member(owner, parts[1]) if owner else self._near(node, parts[0], here)

    def _owner(self, node: ast.AST, parts: list[str]) -> ast.ClassDef | None:
        own = parts[0] in ("self", "cls") and len(parts) > 1
        return self._class_of(self.scope(node)) if own else None

    def _near(self, node: ast.AST, name: str, here: bool) -> list[Bound]:
        scope = self.scope(node)
        while True:
            self.spend()
            if raw := self._bound.get((id(scope), name)):
                self.spend(len(raw))
                at = _start(node) if here else None
                if live := self._live(raw, at, self.around(node)):
                    return live
            # a comprehension and the body of a class run in place, a function runs later
            here = here and isinstance(scope, Comprehension | ast.ClassDef)
            if isinstance(scope, ast.Module):
                return []
            scope = self.scope(scope)
            while isinstance(scope, ast.ClassDef):  # its methods do not see its names
                scope = self.scope(scope)

    def _live(
        self, bounds: list[Bound], at: tuple[int, int] | None, around: set[int]
    ) -> list[Bound]:
        """Those of *bounds* that hold at *at*, or at the end when that is None.

        A value in a block around the place replaces the ones before it. One in another branch, in a
        loop or from another function can be the one or not, so all of these are kept.
        """
        live: list[Bound] = []
        next_turn: list[Bound] = []  # what a loop adds to the list, also when that is a new one
        renewed: set[int] = set()  # the other blocks where the name got a new list so far
        loops = self._loops & around
        left = self._leaves & around - self._jumped
        for b in bounds:
            if b.block == _NOWHERE:
                continue
            later, new = at is not None and b.at > at, b.kind != "added"
            again = self._is_in(b.block, loops)  # another turn of a loop adds to the same list
            if at and not later and self._has_left(b.block, around) and (new or b.how or not again):
                continue
            if later and not again and any(not self._is_in(b.block, {block}) for block in left):
                continue
            if later and not again:
                if new or b.how == "copy":
                    called = _dotted(getattr(b.node, "func", b.node))[1]
                    maybe = getattr(b.node, "args", None) and called != ["list"]
                    if maybe or isinstance(b.node, ast.BoolOp | ast.IfExp):
                        continue  # tools = tools or [x] can be the same list
                    skipped = b.block in self._jumped or self._is_in(b.block, self._tried)
                    if b.block in around and not skipped:
                        break
                    renewed.add(b.block)
                if self._is_in(b.block, renewed):
                    continue
            elif new and not later:
                if b.block in around:
                    live = [*next_turn]
                    loops = {n for n in loops if not self._is_in(b.block, {n})}  # these keep it
                else:
                    renewed.add(b.block)
            elif at and again and not (later or b.how or self._is_in(b.block, renewed)):
                next_turn.append(b)
            live.append(b)
        return [b for b in bounds if b.block == _NOWHERE] + live

    def _has_left(self, block: int, around: set[int]) -> bool:
        """Whether a function ends in *block*, or in one around it that is not in *around*."""
        while block not in around and block != _NOWHERE:
            self.spend()
            if block in self._leaves and block not in self._jumped:
                return True
            block = self._outer.get(block, _NOWHERE)  # none around a comprehension
        return False

    def moment(self, node: ast.expr) -> tuple[int, int] | None:
        """The place of the name *node*, or None in a function that uses it later."""
        scope = self.scope(node)
        home = self._home(scope, getattr(node, "id", ""))[0]
        while scope is not home and isinstance(scope, Comprehension | ast.ClassDef):
            scope = self.scope(scope)
        return _start(node) if scope is home else None

    def _is_in(self, block: int, others: set[int]) -> bool:
        while block not in others and block != _NOWHERE:
            block = self._outer.get(block, _NOWHERE)
        return block in others

    def path(self, node: ast.AST) -> str:
        """The full name of an imported thing, else an empty text."""
        base, parts = self.names(node)
        bound = self.find(node, parts) if base is None else []
        return next((self.full(b, parts) for b in bound if b.kind == "import"), "")

    def full(self, bound: Bound, parts: list[str]) -> str:
        """The full name of *parts*, of which the first is the import *bound*."""
        path = ".".join([bound.path, *parts[1 + bound.passed :]])
        self.spend(len(path) // 5)  # patterns read it
        return self.name(path, MAX_PATH)

    def is_patched(self, node: ast.AST, name: str) -> bool:
        """Whether something sets the attribute *name* of an object of *node* from outside."""
        return name in self.patched

    def member(self, owner: ast.ClassDef | ast.Module, name: str, depth: int = 0) -> list[Bound]:
        """What the class *owner*, or else one that it is made from, holds as *name*."""
        held = self._live(self._bound.get((id(owner), name), []), None, {id(owner.body)})
        held += self._bound.get((id(owner), f"self.{name}"), [])
        self.spend(1 + len(held))
        if held or depth > _MAX_VISITS:
            return held
        bases = [b.node for one in getattr(owner, "bases", ()) for b in self.origins(one)]
        return [
            b for o in bases if isinstance(o, ast.ClassDef) for b in self.member(o, name, depth + 1)
        ]

    def origins(self, node: ast.AST) -> list[Bound]:
        """All that *node* can be, followed to the ends.

        A "definition" is a class of the file, or an object of it, or a function. An "import" is a
        thing from outside or a builtin, and its path goes on with what is done with it. A
        "parameter" is what the file does not explain; its path is that of its type, or "part" in
        data such as ``dict[str, Any]``. A "value" is data. Whoever calls something harmless has to
        look at each. Only what is listed here is data: all else is not explained.
        """
        found: list[Bound] = []
        visits: defaultdict[int, int] = defaultdict(int)
        seen = set()
        stack: list[tuple[ast.AST, tuple[str, ...]]] = [(node, ())]
        while stack:
            one, path = stack.pop()  # with the attributes and the calls "()" that come after it
            if (id(one), path) in seen:
                continue
            seen.add((id(one), path))
            visits[id(one)] += 1
            self.spend(1 + len(path) // 20)
            if visits[id(one)] > _MAX_VISITS:
                found.append(Bound("parameter", one))
                continue
            below: Sequence[ast.expr | None] = []
            match one:
                case ast.Attribute():
                    stack.append((one.value, (self.name(one.attr), *path)))
                case ast.Call() if _HANDS_BACK.fullmatch(self._outside(one.func)):
                    found.append(Bound("value", one))  # a list, or another thing that holds them
                    below = [*one.args, *(k.value for k in one.keywords)]
                case ast.Call(func=ast.Name(id="super")) if owner := self._class_of(
                    self.scope(one)
                ):
                    below = owner.bases
                case ast.Call():
                    stack.append((one.func, ("()", *path)))
                    at = _RUNS_FOR_RESULT.get((_dotted(one.func)[1] or [""])[-1], len(one.args))
                    stack += [(run, ("()", *path)) for run in one.args[at : at + 1]]
                case ast.Await() | ast.Starred() | ast.NamedExpr() | ast.Subscript():
                    below = [one.value]
                case ast.BoolOp():
                    below = one.values
                case ast.UnaryOp():
                    below = [one.operand]
                case ast.BinOp():  # a path and a name below it are a path
                    below = [one.left] if isinstance(one.op, ast.Div) else [one.left, one.right]
                case ast.IfExp():
                    below = [one.body, one.orelse]
                case ast.ListComp() | ast.SetComp() | ast.GeneratorExp():
                    below = [one.elt]
                case ast.List() | ast.Tuple() | ast.Set() | ast.Dict() | ast.DictComp():
                    while path and (path[0] == "()" or path[0] in DATA_METHODS):  # .values()
                        path = path[1:]
                    found.append(Bound("value", one))
                    values = getattr(one, "values", None) or getattr(one, "elts", [])
                    below = [one.value] if isinstance(one, ast.DictComp) else values
                case ast.Lambda():
                    if path[:1] == ("()",):
                        stack.append((one.body, path[1:]))
                    else:
                        found.append(Bound("definition", one))
                case ast.FunctionDef() | ast.AsyncFunctionDef():
                    if path[:1] == ("()",) or _is_property(one):
                        rest = path[1:] if path[:1] == ("()",) else path
                        stack += [(value, rest) for value in self.returned(one)]
                    else:
                        found.append(Bound("definition", one))
                case ast.ClassDef():
                    path = path[1:] if path[:1] == ("()",) else path
                    if not path:
                        found.append(Bound("definition", one))
                        continue
                    held = self.member(one, path[0])
                    for b in held:
                        self._follow(b, path[1:], stack, found)
                    if not held or self.is_patched(one, path[0]):
                        part = path[0] in DATA_METHODS  # state.get("cart") of a TypedDict
                        found.append(Bound("parameter", one, "part" if part else ""))
                case ast.Module():  # another file, which only the names over its border give
                    for b in self.member(one, path[0]) if path else ():
                        self._follow(b, path[1:], stack, found)
                    if not path:
                        found.append(Bound("definition", one))
                case ast.Name(id="self" | "cls") if owner := self._class_of(self.scope(one)):
                    stack.append((owner, path))
                case ast.Name():
                    bounds = self._near(one, self.name(one.id), True)
                    for b in bounds:
                        self._follow(b, path, stack, found)
                    if not bounds and hasattr(builtins, one.id):  # str.upper
                        found.append(Bound("import", one, self._then(one.id, path)))
                    elif not bounds:
                        found.append(Bound("parameter", one))
                # what a caught exception does is silent by choice (spec 229)
                case ast.Constant() | ast.JoinedStr() | ast.Compare() | ast.ExceptHandler():
                    found.append(Bound("value", one))
                case _:
                    found.append(Bound("parameter", one))
            stack += [(value, path) for value in below if value]
        return found or [Bound("parameter", node)]  # a RunContextWrapper without a type in it

    def _outside(self, func: ast.expr) -> str:
        """The full name of a builtin or an imported thing, else an empty text."""
        if isinstance(func, ast.Name) and not self._near(func, self.name(func.id), True):
            return self.name(func.id)
        return self.path(func)

    def _follow(
        self,
        bound: Bound,
        path: tuple[str, ...],
        stack: list[tuple[ast.AST, tuple[str, ...]]],
        found: list[Bound],
    ) -> None:
        if bound.kind == "import":
            found.append(bound._replace(path=self._then(bound.path, path)))
        elif bound.kind == "parameter":
            self._follow_type(bound, path, stack, found)
        else:
            stack.append((bound.node, path))

    def _then(self, path: str, rest: tuple[str, ...]) -> str:
        """``httpx.Client.().get.()``: enough of it to tell a client from an answer."""
        return self.name(".".join([path, *rest[:6]]), MAX_PATH + 6 * MAX_NAME)

    def _follow_type(
        self,
        bound: Bound,
        path: tuple[str, ...],
        stack: list[tuple[ast.AST, tuple[str, ...]]],
        found: list[Bound],
    ) -> None:
        """What a parameter or a field is by its type: a class of this file, data, or not known."""
        kinds = [(getattr(bound.node, "annotation", None), False)]
        while kinds:
            self.spend()
            kind, part = kinds.pop()  # *part*: of a list or a dict
            if isinstance(kind, ast.Constant) and isinstance(kind.value, str):  # "Mailer"
                parts = [self.name(kind.value)]
                named = self.find(bound.node, parts, here=False)
            elif isinstance(kind, ast.Constant) and kind.value is None:
                continue
            elif isinstance(kind, ast.BinOp):  # str | None
                kinds += [(kind.left, part), (kind.right, part)]
                continue
            else:
                inner = kind.slice if isinstance(kind, ast.Subscript) else None
                outer = kind.value if isinstance(kind, ast.Subscript) else kind
                parts = self.names(outer)[1] if outer else []
                several = inner.elts if isinstance(inner, ast.Tuple) else [inner] if inner else []
                name = parts[-1] if parts else ""
                if name in ("Optional", "Union", "Annotated"):
                    kinds += [(k, part) for k in several[: 1 if name == "Annotated" else None]]
                    continue
                if _PLAIN_TYPE.fullmatch(name):
                    found.append(Bound("value", bound.node))
                    kinds += [(k, True) for k in several] if name != "Literal" else []
                    if not several and name in _HOLDS_ANYTHING:
                        found.append(Bound("parameter", bound.node, "part"))
                    continue
                named = self.find(bound.node, parts, here=False) if parts else []
                if name.endswith("Wrapper") and path[:1] == ("context",):  # RunContextWrapper[Desk]
                    kinds += [(k, part) for k in several]
                    path = path[1:]
                    continue
            classes = [b.node for b in named if isinstance(b.node, ast.ClassDef)]
            stack += [(one, path) for one in classes]
            if not classes:
                full = "".join([self.full(b, parts) for b in named if b.kind == "import"][:1])
                found.append(Bound("parameter", bound.node, "part" if part else full))

    def returned(self, function: ast.AST, kinds: tuple[type[_Gives], ...] = ()) -> list[ast.expr]:
        return [
            n.value
            for n in self.nodes(function)
            if isinstance(n, kinds or _Gives) and n.value and self.scope(n) is function
        ]


def _evaluated_outside(node: ast.AST) -> list[ast.expr]:
    """The parts of a definition or a comprehension that belong to the code around it."""
    match node:
        case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.Lambda():
            defaults = [d for d in (*node.args.defaults, *node.args.kw_defaults) if d]
            return [*getattr(node, "decorator_list", []), *defaults]
        case ast.ClassDef():
            return [*node.decorator_list, *node.bases, *(k.value for k in node.keywords)]
        case ast.ListComp() | ast.SetComp() | ast.DictComp() | ast.GeneratorExp():
            return [node.generators[0].iter]
    return []


def _start(node: ast.AST) -> tuple[int, int]:
    return getattr(node, "lineno", 0), getattr(node, "col_offset", 0)


def _end(node: ast.AST) -> tuple[int, int]:
    return getattr(node, "end_lineno", None) or 0, getattr(node, "end_col_offset", None) or 0


def _list_of(value: ast.expr) -> ast.List:
    return ast.List([value], ast.Load(), lineno=value.lineno)


def _under_key(key: ast.expr | str | None, value: ast.expr) -> ast.expr:
    if key is None:  # update(**more)
        return value
    key = ast.Constant(key) if isinstance(key, str) else key
    return ast.Dict([key], [value], lineno=value.lineno)


def _added_to(name: str, value: ast.expr) -> list[ast.expr]:
    """What ``tools + [x]`` or ``[*tools, x]`` adds to the list *name*, else nothing."""
    parts, left = [], value
    while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
        parts.append(left.right)
        left = left.left
    parts = value.elts if isinstance(value, ast.List) else [*parts, left]
    rest = [
        p for p in parts if _dotted(p.value if isinstance(p, ast.Starred) else p) != (None, [name])
    ]
    if len(rest) == len(parts):
        return []
    if isinstance(value, ast.List):
        return [ast.List(rest, ast.Load(), lineno=value.lineno)]
    return rest


def _is_open(value: ast.expr | None) -> bool:
    """Whether a field with a type gets its value elsewhere: none, None or ``Field(...)``."""
    if isinstance(value, ast.Call):
        return _dotted(value.func)[1][-1:] in (["Field"], ["field"], ["PrivateAttr"])
    return value is None or (isinstance(value, ast.Constant) and value.value is None)


def _is_property(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return any(
        _dotted(d)[1][-1:] in (["property"], ["cached_property"]) for d in function.decorator_list
    )


def _is_field(parts: list[str]) -> bool:
    """``agent.tools`` and ``self.agent.tools``, but not ``tools`` or ``self.tools``."""
    return len(parts) > (2 if parts[:1] in (["self"], ["cls"]) else 1)
