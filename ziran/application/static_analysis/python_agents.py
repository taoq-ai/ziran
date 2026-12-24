"""The agents of a Python file and the tools each one gets, from the syntax tree (spec 229).

For LangChain, LangGraph, CrewAI and the OpenAI Agents SDK. The file is untrusted: nothing is
imported or run. A list of tools that is not understood is a gap, never "no tools".
"""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal, NamedTuple

from ziran.application.static_analysis.python_names import _dotted
from ziran.application.static_analysis.python_tools import (
    MAX_NAME,
    MAX_PATH,
    SDK,
    Function,
    PythonTool,
    read_tool,
    string,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

_MAX_STEPS = 300_000  # names and values looked at for one agent
_MAX_STEPS_OF_FILE = 2_000_000
_MAX_DEPTH = 20  # a list in a variable in a call in a variable ...
_MAKES_AGENT = re.compile(
    r"(?:create|build|make|init|initialize)_\w*agent\w*|\w*Agent(?:Executor)?|ToolNode|bind_tools"
    r"|from_(?:agent|llm)_and_tools"
)
# The factories of the SDKs that give an agent no tools but those it is handed.
_PLAIN_MAKER = re.compile(
    r"(?:Realtime|Lite)?Agent(?:Executor)?|ToolNode|bind_tools|from_\w+|(?:create|initialize)_agent"
    r"|create_(?:react|tool_calling|openai_tools|openai_functions|structured_chat|xml|json_chat"
    r"|self_ask_with_search)_agent"
)
_TOOLS_FIRST = ("initialize_agent", "ToolNode", "bind_tools")  # the others take the model first
_TOOL_ARGUMENT = re.compile(r"\w*tool(?:s|sets?|kits?)|mcps|mcp_servers|functions")
_TEXT_CALLS = ("format", "format_messages", "format_prompt", "partial", "render")
_SAME_TOOLS = ("list", "tuple", "set", "sorted", "reversed", "filter", "copy", "values", "dict")

_Scope = ast.Module | Function | ast.Lambda | ast.ClassDef


class Bound(NamedTuple):
    #: "added": put into the list or dict that the name stands for
    kind: Literal["value", "added", "import", "definition", "parameter"]
    node: ast.AST
    path: str = ""  # of an import, in full


@dataclass
class PythonAgent:
    name: str
    line: int
    named: bool  # the name stands in the code, and is not that of a variable or a function
    tools: list[PythonTool] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    too_large: bool = False  # a limit was hit, so the rest of it is unknown
    scope: int = 0  # the function or class around it


class _TooLargeError(Exception):
    pass


def uses_sdk(tree: ast.Module) -> bool:
    return any(
        SDK.fullmatch(name.partition(".")[0])
        for node in ast.walk(tree)
        for name in (
            [alias.name for alias in node.names]
            if isinstance(node, ast.Import)
            else [node.module or ""]
            if isinstance(node, ast.ImportFrom) and not node.level
            else []
        )
    )


def find_agents(tree: ast.Module, fallback: str) -> list[PythonAgent]:
    """The agents of a file; *fallback* names one that nothing names.

    A LangGraph model and its ``ToolNode`` get the same tools, so an agent without a name of its
    own is left out when another one has exactly its tools. Tools that are not known are the same
    in one function only.
    """
    file = SourceFile(tree)
    found = [a for call in file.calls if (a := file.agent(call, fallback))]
    kept: dict[object, PythonAgent] = {}
    for agent in sorted(found, key=lambda a: not a.named):
        same = frozenset(map(id, agent.tools)), tuple(agent.gaps), agent.scope if agent.gaps else 0
        if agent.named or same not in kept:
            kept[same if same not in kept else id(agent)] = agent
    return sorted(kept.values(), key=lambda a: a.line)


class SourceFile:
    """What each name of a file stands for, and the agents built from it."""

    def __init__(self, tree: ast.Module) -> None:
        self.calls: list[ast.Call] = []
        self._steps = self._steps_of_agent = 0
        self._scope: dict[int, _Scope] = {}  # of each node, by id; the tree keeps the ids alive
        self._bound: defaultdict[tuple[int, str], list[Bound]] = defaultdict(list)
        self._variable: dict[int, str] = {}  # that each value goes to
        self._renamed: dict[str, str] = {}  # from langchain.agents import create_agent as make
        self._global: set[tuple[int, str]] = set()
        self._fields: defaultdict[str, list[ast.AST]] = defaultdict(list)  # agent.tools = [...]
        self._made: dict[int, PythonTool] = {}
        self._taken: set[int] = set()  # what the lists of the current agent hold
        self._module = tree
        self._added: list[tuple[ast.AST, list[str], ast.AST]] = []
        stack: list[tuple[ast.AST, _Scope]] = [(tree, tree)]
        while stack:
            node, scope = stack.pop()
            self._scope[id(node)] = scope
            self._bind(node, scope)
            inner = node if isinstance(node, _Scope) else scope
            # reversed, so that the first statement is the first one read
            stack += [(child, inner) for child in ast.iter_child_nodes(node)][::-1]
        for node, parts, value in self._added:  # once every variable is known
            self._scope[id(value)] = self._scope[id(node)]
            if _is_field(parts):
                self._fields[".".join(parts)].append(value)
            elif owner := self._owner(node, parts):
                self._bound[id(owner), ".".join(parts)].append(Bound("added", value))
            else:
                self._near(self._scope[id(node)], parts[0]).append(Bound("added", value))

    # ── What a name stands for ─────────────────────────────────────

    def _bind(self, node: ast.AST, scope: _Scope) -> None:
        def bind(name: str, kind: Literal["import", "definition", "parameter"], path: str) -> None:
            # one more than the limit, so that ``full`` can tell
            self._bound[id(scope), name].append(Bound(kind, node, path[: MAX_PATH + 1]))

        match node:
            case ast.Import():
                for alias in node.names:
                    root = alias.name.partition(".")[0]
                    bind(alias.asname or root, "import", alias.name if alias.asname else root)
            case ast.ImportFrom():
                for alias in node.names:
                    module = "." * node.level + (node.module or "")
                    if alias.asname:
                        self._renamed[alias.asname] = alias.name
                    bind(alias.asname or alias.name, "import", f"{module}.{alias.name}")
            case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef():
                bind(node.name, "definition", "")
            case ast.arg():
                bind(node.arg, "parameter", "")
            case ast.AnnAssign(target=ast.Name() as target, value=None):  # filled from outside
                bind(target.id, "parameter", "")
            case ast.Global():
                self._global.update((id(scope), name) for name in node.names)
            case ast.Assign():
                for one in node.targets:
                    self._assign(one, node.value, scope)
            case ast.AnnAssign(value=ast.AST()) | ast.NamedExpr():
                self._assign(node.target, node.value, scope)  # type: ignore[arg-type]
            case ast.withitem(optional_vars=ast.AST() as target):
                self._assign(target, node.context_expr, scope)
            case ast.For() | ast.AsyncFor() | ast.comprehension():
                self._assign(node.target, node.iter, scope)
            case ast.ExceptHandler(name=str(name)) | ast.MatchAs(name=str(name)):
                self._bound[id(scope), name].append(Bound("value", node))
            case ast.MatchStar(name=str(name)) | ast.MatchMapping(rest=str(name)):
                self._bound[id(scope), name].append(Bound("value", node))
            case ast.AugAssign():
                self._add(node, node.target, node.value)
            case ast.Call():
                self.calls.append(node)
                if isinstance(node.func, ast.Attribute):
                    given = node.args[-1:]
                    if node.func.attr == "update":
                        given += [k.value for k in node.keywords]
                    elif node.func.attr in ("append", "insert", "add", "setdefault"):
                        given = [_list_of(one) for one in given]
                    elif node.func.attr != "extend":
                        given = []
                    for one in given:
                        self._add(node, node.func.value, one)

    def _add(self, node: ast.AST, target: ast.AST, value: ast.AST) -> None:
        base, parts = _dotted(target)
        if base is None:
            self._added.append((node, parts, value))

    def _assign(self, target: ast.AST, value: ast.expr, scope: _Scope) -> None:
        if isinstance(target, ast.Tuple | ast.List):
            same = isinstance(value, ast.Tuple | ast.List) and len(value.elts) == len(target.elts)
            for i, one in enumerate(target.elts):
                self._assign(one, value.elts[i] if same else value, scope)  # type: ignore[attr-defined]
            return
        if isinstance(target, ast.Subscript):  # TOOLS["read"] = read_note
            self._add(target, target.value, _list_of(value))
            return
        base, parts = _dotted(target)
        if base is not None:
            return
        name = ".".join(parts)
        self._variable.setdefault(id(value), name)
        if _is_field(parts):
            self._fields[name].append(value)
            return
        if parts[0] == "self":
            scope = self._class_of(scope) or scope
        elif (id(scope), name) in self._global:
            scope = self._module
        self._bound[id(scope), name].append(Bound("value", value))

    def _class_of(self, scope: _Scope) -> ast.ClassDef | None:
        while not isinstance(scope, ast.ClassDef | ast.Module):
            scope = self.scope(scope)
        return scope if isinstance(scope, ast.ClassDef) else None

    def scope(self, node: ast.AST) -> _Scope:
        return self._scope[id(node)]

    def spend(self, steps: int = 1) -> None:
        self._steps += steps
        self._steps_of_agent += steps
        if self._steps_of_agent > _MAX_STEPS or self._steps > _MAX_STEPS_OF_FILE:
            raise _TooLargeError

    def nodes(self, node: ast.AST) -> Iterator[ast.AST]:
        for one in ast.walk(node):
            self.spend()
            yield one

    def find(self, node: ast.AST, parts: list[str]) -> list[Bound]:
        """What the first of *parts* (``self.x``: the first two) is where *node* stands."""
        owner = self._owner(node, parts)
        bound = self.member(owner, parts[1]) if owner else self._near(self.scope(node), parts[0])
        self.spend(len(parts) + len(bound))
        return bound

    def _owner(self, node: ast.AST, parts: list[str]) -> ast.ClassDef | None:
        own = parts[0] in ("self", "cls") and len(parts) > 1
        return self._class_of(self.scope(node)) if own else None

    def _near(self, scope: _Scope, name: str) -> list[Bound]:
        bound = self._bound.get((id(scope), name), [])
        while not bound and not isinstance(scope, ast.Module):
            scope = self.scope(scope)
            if not isinstance(scope, ast.ClassDef):  # its methods do not see its names
                bound = self._bound.get((id(scope), name), [])
        return bound

    def path(self, node: ast.AST) -> str:
        """The full name of an imported thing, else an empty text."""
        base, parts = _dotted(node)
        bound = self.find(node, parts) if base is None else []
        return next((self.full(b, parts) for b in bound if b.kind == "import"), "")

    def full(self, bound: Bound, parts: list[str]) -> str:
        """The full name of *parts*, of which the first is the import *bound*."""
        length = len(bound.path) + sum(map(len, parts))
        if length > MAX_PATH:
            raise _TooLargeError
        self.spend(length // 5)  # patterns read it
        return ".".join([bound.path, *parts[1:]])

    def defines(self, node: ast.expr) -> bool:
        """Whether *node* is a method or a function of this file, and nothing else."""
        whole = self._whole(node)
        return bool(whole) and all(b.kind == "definition" for b in whole)

    def member(self, owner: ast.AST, name: str) -> list[Bound]:
        """What the class *owner* holds as *name*."""
        return [b for n in (name, f"self.{name}") for b in self._bound.get((id(owner), n), ())]

    def _whole(self, node: ast.AST, depth: int = 0) -> list[Bound]:
        """What all of a name stands for: the method for ``kit.search`` after ``kit = Kit()``."""
        base, parts = _dotted(node)
        if base is None:
            bound = self.find(node, parts)
            if not _is_field(parts):
                return bound
            made: list[ast.AST] = [b.node for b in bound if b.kind == "value"]
        else:
            bound, made = [], [base]
        calls = [m for m in made if isinstance(m, ast.Call) and depth < _MAX_DEPTH]
        owners = [b for m in calls for b in self._whole(m.func, depth + 1)]
        owners += [b for b in bound if isinstance(b.node, ast.ClassDef)]  # Kit.TOOLS
        held = [b for o in owners for b in self.member(o.node, parts[-1] if parts else "")]
        return held + [b for b in bound if b.kind in ("import", "parameter")]

    # ── The agents ─────────────────────────────────────────────────

    def agent(self, call: ast.Call, fallback: str) -> PythonAgent | None:
        """The agent that *call* makes, if it makes one."""
        # Agent[Context](...)
        func = call.func.value if isinstance(call.func, ast.Subscript) else call.func
        last = (_dotted(func)[1] or [""])[-1]
        last = self._renamed.get(last, last) if isinstance(func, ast.Name) else last
        makes = _MAKES_AGENT.fullmatch(last)
        given = [
            k.value
            for k in call.keywords
            if k.arg == "tools" or (makes and k.arg and _TOOL_ARGUMENT.fullmatch(k.arg))
        ]
        if not (makes or given):
            return None
        keywords = {k.arg: k.value for k in call.keywords}
        scope = id(self.scope(call))
        agent = PythonAgent(fallback, call.lineno, named=False, scope=scope)
        self._taken, self._steps_of_agent = set(), 0
        try:
            # prompt.partial(tools="...") writes a text, functools.partial(Agent, ...) does not
            if last in _TEXT_CALLS and not self.path(func):
                return None
            self._name_agent(agent, call, keywords)
            if not given and (last[:1].islower() or last in _TOOLS_FIRST):
                given = [a for a in call.args if self._is_list(a)][:1]
                sure = last in _TOOLS_FIRST or SDK.fullmatch(self.path(func).partition(".")[0])
                if sure and not given:
                    given = call.args[last not in _TOOLS_FIRST :][:1]
            for argument in given:
                self._collect(agent, argument, 0)
            if (
                makes
                and not (_PLAIN_MAKER.fullmatch(last) or "toolkit" in keywords)
                and SDK.fullmatch(self.path(func).partition(".")[0])
            ):
                agent.gaps.append(f"'{last}' adds tools of its own")
            if "apps" in keywords:
                agent.gaps.append("'apps' adds the tools of other services")
            if None in keywords and "tools" not in keywords:
                agent.gaps.append("some of its arguments come from a dict")
            switch = keywords.get("allow_code_execution")  # CrewAI adds the interpreter itself
            if switch and not (isinstance(switch, ast.Constant) and not switch.value):
                line = switch.lineno
                agent.tools.append(PythonTool("allow_code_execution", line, {"execute_code": line}))
            for value in self._fields.get(f"{self._variable.get(id(call))}.tools", ()):
                self._collect(agent, value, 0)
        except Exception:  # whatever a hostile file provokes, the other agents are still read
            agent.gaps.append("it is too large to read in full")
            agent.too_large = True
        agent.tools = list({id(t): t for t in agent.tools}.values())
        agent.name = agent.name[:MAX_NAME]
        agent.gaps = list(dict.fromkeys(gap[:MAX_NAME] for gap in agent.gaps))
        agent.too_large |= any(tool.too_large for tool in agent.tools)
        return agent

    def _is_list(self, node: ast.AST) -> bool:
        """Whether *node* is a list of something else than texts and numbers."""
        bound = self.find(node, [node.id]) if isinstance(node, ast.Name) else []
        return any(
            isinstance(n, ast.List) and any(not isinstance(e, ast.Constant) for e in n.elts)
            for n in (node, *(b.node for b in bound))
        )

    def _name_agent(
        self, agent: PythonAgent, call: ast.Call, keywords: dict[str | None, ast.expr]
    ) -> None:
        for key in ("name", "role", "config"):
            value: ast.AST | None = keywords.get(key)
            if key == "config" and isinstance(value, ast.Subscript):  # self.agents_config["x"]
                value = value.slice
            elif isinstance(value, ast.Name) and (bound := self.find(value, [value.id])):
                value = bound[0].node
            if name := _text(value):
                agent.name, agent.named = name, True
                return
        scope = self.scope(call)
        while isinstance(scope, ast.Lambda):
            scope = self.scope(scope)
        around = agent.name if isinstance(scope, ast.Module) else scope.name
        agent.name = self._variable.get(id(call), around).rpartition(".")[2]

    # ── The tools of an agent ──────────────────────────────────────

    def _collect(self, agent: PythonAgent, node: ast.AST, depth: int) -> None:
        """Add the tools *node* stands for: a list of them, a variable, a call or one tool."""
        self.spend()
        if id(node) in self._taken:  # tools = tools + [search]
            return
        self._taken.add(id(node))
        line = getattr(node, "lineno", agent.line)
        if depth > _MAX_DEPTH:
            agent.gaps.append(f"the tools at line {line} are nested too deep")
            return
        below: list[ast.AST] = []
        match node:
            case ast.Constant(value=None):
                pass
            case ast.List() | ast.Tuple() | ast.Set():
                below += node.elts
            case ast.Starred() | ast.Await() | ast.NamedExpr() | ast.Subscript():
                below.append(node.value)
            case ast.BinOp():
                below += [node.left, node.right]
            case ast.BoolOp():
                below += node.values
            case ast.IfExp():
                below += [node.body, node.orelse]
            case ast.ListComp(
                elt=ast.Name(id=item), generators=[ast.comprehension(target=ast.Name(id=one))]
            ) if item == one:
                below.append(node.generators[0].iter)
            case ast.Dict() if name := self._schema_name(node):
                self._by_name(agent, node, name)
            case ast.Dict():
                below += [v for v in node.values if v]
            case ast.Constant(value=str(name)):
                self._by_name(agent, node, name)
            case ast.Lambda():
                agent.tools.append(self._tool(node, f"lambda at line {line}"))
            case ast.Name() | ast.Attribute():
                self._collect_name(agent, node, depth)
            case ast.Call():
                self._collect_call(agent, node, depth)
            case _:
                agent.gaps.append(f"the tools at line {line} are not a plain list")
        for value in below:
            self._collect(agent, value, depth + 1)

    def _schema_name(self, node: ast.Dict) -> str | None:
        """The name in ``{"type": "function", "function": {"name": "x"}}``."""
        found: dict[object, str | None] = {}
        for one in self.nodes(node):
            for key, value in (
                zip(*(one.keys, one.values), strict=True) if isinstance(one, ast.Dict) else ()
            ):
                if isinstance(key, ast.Constant) and key.value in ("name", "type"):
                    found.setdefault(key.value, _text(value))
        return found.get("name") or found.get("type")

    def _by_name(
        self, agent: PythonAgent, node: ast.expr, name: str, why: str = "only its name is given"
    ) -> None:
        if not (tool := self._made.get(id(node))):
            tool = PythonTool(name[: MAX_NAME + 1], node.lineno, gaps=[why])
            self._made[id(node)] = tool
        agent.tools.append(tool)

    def _collect_name(self, agent: PythonAgent, node: ast.expr, depth: int) -> None:
        name = (_dotted(node)[1] or ["the value"])[-1]
        bound = self._whole(node)
        for one in bound:
            if one.kind == "parameter":
                agent.gaps.append(f"'{name}' comes from the caller")
            elif one.kind in ("value", "added"):
                if not _is_empty(one.node):
                    self._collect(agent, one.node, depth + 1)
                elif len(bound) == 1:
                    agent.gaps.append(f"'{name}' starts empty and is filled elsewhere")
            elif isinstance(one.node, Function) and any(
                _dotted(d)[1][-1:] in (["property"], ["cached_property"])
                for d in one.node.decorator_list
            ):
                self._collect_returned(agent, one.node, name, depth)
            else:
                own = one.kind == "definition"
                agent.tools.append(self._tool(one.node if own else node, name))
        if not bound:
            self._by_name(agent, node, name, "it is not defined in this file")

    def _collect_call(self, agent: PythonAgent, node: ast.Call, depth: int) -> None:
        base, parts = _dotted(node.func)
        name = parts[-1] if parts else "tool"
        used = [b.node for b in self._whole(node.func) if b.kind == "definition"]
        if name in _SAME_TOOLS and not used:
            same = [node.func.value] if isinstance(node.func, ast.Attribute) else node.args[-1:]
            if name == "dict":
                same += [k.value for k in node.keywords]
            for value in same:
                self._collect(agent, value, depth + 1)
            return
        for one in used:
            if isinstance(one, ast.ClassDef):
                agent.tools.append(self._tool(one, name))
            else:  # get_tools() and make_search_tool(index)
                self._collect_returned(agent, one, name, depth)
        if used:
            return
        for value in node.args:  # with_approval([search, share])
            if self._is_list(value):
                agent.gaps.append(f"'{name}' may change its tools")
                self._collect(agent, value, depth + 1)
                return
        if isinstance(base, ast.Call) and name[:1].islower():  # Kit(db).get_tools()
            name = (_dotted(base.func)[1] or [name])[-1]
        for value in (*node.args, *(k.value for k in node.keywords)):
            inner = _dotted(value)[1]  # StructuredTool.from_function(search)
            if inner and any(b.kind == "definition" for b in self._whole(value)):
                name = inner[-1]
                break
        tool = self._tool(node, name)
        agent.tools.append(tool)
        if tool.effects:
            return
        for value in node.args:  # function_tool(f), in a function that registers f
            if isinstance(value, ast.Name) and any(
                b.kind == "parameter" for b in self.find(value, [value.id])
            ):
                agent.gaps.append(f"'{value.id}' comes from the caller")

    def _collect_returned(
        self, agent: PythonAgent, function: ast.AST, name: str, depth: int
    ) -> None:
        returned = [
            n.value
            for n in self.nodes(function)
            if isinstance(n, ast.Return) and n.value and self.scope(n) is function
        ]
        for value in returned:
            self._collect(agent, value, depth + 1)
        if not returned:
            agent.gaps.append(f"'{name}' returns no tools that can be read")

    def _tool(self, node: ast.AST, name: str) -> PythonTool:
        """The tool that a definition, a call or an imported name stands for."""
        if not (tool := self._made.get(id(node))):
            tool = PythonTool(_stated_name(node) or name, getattr(node, "lineno", 1))
            self._made[id(node)] = tool
            read_tool(tool, node, self)
        return tool


def _list_of(value: ast.expr) -> ast.List:
    return ast.List([value], ast.Load(), lineno=value.lineno)


def _is_empty(node: ast.AST) -> bool:
    match node:
        case ast.List(elts=[]) | ast.Dict(keys=[]):
            return True
        case ast.Call(func=ast.Name(id="list" | "dict" | "set" | "OrderedDict"), args=[]):
            return not node.keywords
        case ast.Call(func=ast.Name(id="defaultdict")):
            return len(node.args) < 2 and not node.keywords
    return False


def _is_field(parts: list[str]) -> bool:
    """``agent.tools`` and ``self.agent.tools``, but not ``tools`` or ``self.tools``."""
    return len(parts) > (2 if parts[:1] in (["self"], ["cls"]) else 1)


def _stated_name(node: ast.AST) -> str | None:
    """The name a tool states: ``@tool("x")``, ``Tool(name="x")``, ``name = "x"`` in a class."""
    if isinstance(node, ast.ClassDef):
        for part in node.body:
            match part:
                case (
                    ast.Assign(targets=[ast.Name(id="name")])
                    | ast.AnnAssign(target=ast.Name(id="name"))
                ):
                    return _text(part.value)
        return None
    for call in getattr(node, "decorator_list", [node]):
        if isinstance(call, ast.Call):
            # @tool("x") and Tool("x", ...), but not FileReadTool("notes.txt")
            first = call is not node or _dotted(call.func)[1][-1:] == ["Tool"]
            named = [
                k.value for k in call.keywords if k.arg in ("name", "name_override", "tool_name")
            ]
            for value in (*named, *(call.args[:1] if first else ())):
                if name := _text(value):
                    return name
    return None


def _text(node: ast.AST | None) -> str | None:
    """The text of *node* on one line. One over the limit stays over it, so that it counts as cut."""
    text = string(node) or ""
    return text[: MAX_NAME + 1] if len(text) > MAX_NAME else " ".join(text.split()) or None
