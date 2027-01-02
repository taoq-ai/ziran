"""The agents of a Python file and the tools each one gets, from the syntax tree (spec 229).

For LangChain, LangGraph, CrewAI and the OpenAI Agents SDK. The file is untrusted: nothing is
imported or run. A list of tools that is not understood is a gap, never "no tools".
"""

from __future__ import annotations

import ast
import re
from contextlib import suppress
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING

from ziran.application.static_analysis.python_imports import Folder, ImportedNames
from ziran.application.static_analysis.python_names import _dotted
from ziran.application.static_analysis.python_scopes import (
    _NOWHERE,
    AGAIN,
    Bound,
    Function,
    When,
    _is_field,
    _is_property,
)
from ziran.application.static_analysis.python_tools import (
    _MAKES_TOOL,
    SDK,
    TAKES_CODE,
    PythonTool,
    read_tool,
    string,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

_NO_SIDE: When = frozenset()
_GONE = (-1, 0)  # in a ``When``: replaced before the agent gets it, but for a break or an error
# of a dict: what it is, and its kind. Two of one kind are apart, but a "name" or None can be any key
_Key = tuple[object, object]
_Items = dict[_Key, list[ast.expr]]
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
_NAMES = ("name", "name_override", "tool_name")  # the arguments that state the name of a tool
# FileReadTool, Kit.from_x and Kit.().get_tools, but no class that makes a tool of what it is given
_READY_MADE = re.compile(
    r"(?:.*\.)?(?!(?:Structured|Function)?Tool\b)([A-Z]\w*)(?:\.from_\w+)?(?:\.\(\)\.\w+)*"
)
_TOOLS_FIRST = ("initialize_agent", "ToolNode", "bind_tools")  # the others take the model first
_TOOL_ARGUMENT = re.compile(r"\w*tool(?:s|sets?|kits?)|mcps|mcp_servers|functions")
_TEXT_CALLS = ("format", "format_messages", "format_prompt", "partial", "render")
_SAME_TOOLS = ("list", "tuple", "set", "sorted", "reversed", "filter", "copy", "values", "dict")

_ENDED = "it is too large to read in full"


@dataclass
class PythonAgent:
    name: str
    line: int
    named: bool  # the name stands in the code, and is not that of a variable or a function
    tools: list[PythonTool] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    too_large: bool = False  # a limit was hit, so the rest of it is unknown
    scope: int = 0  # the function or class around it
    call: int = 0  # that makes it, the same in each reading of a tree
    picks: int = 0  # looks at the sides of its tools, for the limit of the analysis
    # by the id of a tool that is not always there: each way to it over the sides of an if, in the
    # order of the file, since a limit can cut them
    when: dict[int, dict[When, None]] = field(default_factory=dict)
    choices: dict[int, str] = field(default_factory=dict)  # what an if or another choice is about
    unsure: set[int] = field(default_factory=set)  # those of which one side may never be taken
    followed: bool = False  # other files were opened for the agents of its file
    file: str = ""
    clean: bool = False  # no combination and no gap
    unread: dict[str, set[int]] = field(default_factory=dict)  # as that of a tool

    def gap(self, reason: str, node: ast.AST) -> None:
        self.gaps.append(reason)
        self.unread.setdefault(reason, set()).add(id(node))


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


def find_agents(
    tree: ast.Module, fallback: str, folder: Folder | None = None, path: Path = Path()
) -> list[PythonAgent]:
    """The agents of a file; *fallback* names one that nothing names.

    A LangGraph model and its ``ToolNode`` get the same tools, so an agent without a name of its
    own is left out when another one has exactly its tools. Tools that are not known are the same
    in one function only. With a *folder* the file at *path* is followed into the others there.
    """
    file = SourceFile(tree, folder, path)
    found = [a for call in file.calls if (a := file.agent(call, fallback))]
    for agent in found:
        agent.followed = file.followed
    file.close()
    kept: dict[object, PythonAgent] = {}
    for agent in sorted(found, key=lambda a: not a.named):
        where = agent.scope if agent.gaps else 0
        if agent.followed and _ENDED in agent.gaps:  # the rest of it is not known
            where = agent.call
        same = frozenset(map(id, agent.tools)), tuple(agent.gaps), where
        if agent.named or same not in kept:
            kept[same if same not in kept else id(agent)] = agent
    return sorted(kept.values(), key=lambda a: a.line)


class SourceFile(ImportedNames):
    """The names of a file, and the agents and the tools built from them."""

    def __init__(self, tree: ast.Module, folder: Folder | None = None, path: Path = Path()) -> None:
        super().__init__(tree, folder, path)
        self._made: dict[int, PythonTool] = {}
        self._steps_of_names = 0
        self._taken: set[object] = set()  # what the lists of the current agent hold
        self._around: set[int] = set()  # the call that makes the current agent
        self._members = cache(_members)
        self._returned: set[int] = set()  # the values that a function returns
        self._own = _NO_SIDE  # the sides that this call is on
        self._when = _NO_SIDE  # and those that lead to the value that is read
        self._sides: dict[int, When] = {}  # of each value of a name that is read now

    def _whole(self, node: ast.AST) -> list[Bound]:
        """What all of a name stands for: the method for ``kit.search`` after ``kit = Kit()``."""
        base, parts = self.names(node)
        if base is None and not _is_field(parts):
            return self.find(node, parts)
        if not isinstance(node, ast.Attribute):
            return []
        held = []
        for one in self.origins(node.value):
            if isinstance(one.node, ast.ClassDef | ast.Module) and one.kind == "definition":
                held += self.member(one.node, parts[-1])
                if isinstance(one.node, ast.Module):  # tools.TOOLS.append(search)
                    held += [Bound("added", v) for v in self._fields.get(".".join(parts), ())]
            elif one.kind in ("import", "parameter"):
                held.append(one)
        return held

    # ── The agents ─────────────────────────────────────────────────

    def agent(self, call: ast.Call, fallback: str) -> PythonAgent | None:
        """The agent that *call* makes, if it makes one."""
        # Agent[Context](...)
        func = call.func.value if isinstance(call.func, ast.Subscript) else call.func
        self.cut = False
        last = (self.names(func)[1] or [""])[-1]
        last = self.name(self._renamed.get(last, last)) if isinstance(func, ast.Name) else last
        makes = self.cut or _MAKES_AGENT.fullmatch(last)  # a name that was cut can say anything
        keywords = {k.arg and self.name(k.arg): k.value for k in call.keywords}
        given = [
            value
            for key, value in keywords.items()
            if key == "tools" or (makes and key and _TOOL_ARGUMENT.fullmatch(key))
        ]
        if not (makes or given):
            return None
        scope = id(self.scope(call))
        agent = PythonAgent(fallback, call.lineno, named=False, scope=scope, call=id(call))
        self._taken, self._steps_of_agent = set(), 0
        try:
            self.spend()  # before the next line, which takes long in a deep file
            self._around = self.around(call)
            self._own = self._when = self.sides(call, self._around)
            # prompt.partial(tools="...") writes a text, functools.partial(Agent, ...) does not
            if last in _TEXT_CALLS and not self.written(func):
                return None
            base, parts = self.names(func)
            for one in [] if base else self.find(func, parts):
                if one.kind == "import" and (why := self.doubt(one, parts)):
                    agent.gaps.append(why)
            cut = self.cut
            self._name_agent(agent, call, keywords)
            self.cut = cut  # a role can be a long text, and hides nothing
            if not given and (last[:1].islower() or last in _TOOLS_FIRST):
                given = [a for a in call.args if self._is_list(a)][:1]
                sure = last in _TOOLS_FIRST or SDK.fullmatch(self.written(func).partition(".")[0])
                if sure and not given:
                    given = call.args[last not in _TOOLS_FIRST :][:1]
            for argument in given:
                self._collect(agent, argument, 0)
            if (
                makes
                and not (_PLAIN_MAKER.fullmatch(last) or "toolkit" in keywords)
                and SDK.fullmatch(self.written(func).partition(".")[0])
            ):
                agent.gaps.append(f"'{last}' adds tools of its own")
            if "apps" in keywords:
                agent.gaps.append("'apps' adds the tools of other services")
            if "config" in keywords and not given and self._has_tools(call):
                agent.gaps.append("its config file can name tools of the class")
            if None in keywords and "tools" not in keywords:
                agent.gaps.append("some of its arguments come from a dict")
            switch = keywords.get("allow_code_execution")  # CrewAI adds the interpreter itself
            if switch and not (isinstance(switch, ast.Constant) and not switch.value):
                line = switch.lineno
                self._give(agent, PythonTool("allow_code_execution", line, {"execute_code": line}))
            for value in self._fields.get(f"{self._variable.get(id(call))}.tools", ()):
                self._place(agent, call, [Bound("value", call), Bound("added", value)], "'tools'")
                self._collect(agent, value, 0)
        except Exception:  # whatever a hostile file provokes, the other agents are still read
            agent.gaps.append(_ENDED)
            agent.too_large = True
        agent.tools = list({id(t): t for t in agent.tools}.values())
        agent.when = {k: ways for k, ways in agent.when.items() if self._own not in ways}
        if self.cut:
            agent.gaps.append("a name is too long to read")
        agent.gaps = list(dict.fromkeys(agent.gaps))
        agent.too_large |= self.cut or any(tool.too_large for tool in agent.tools)
        return agent

    def _has_tools(self, call: ast.Call) -> bool:
        """Whether the class around *call* has methods that CrewAI finds as tools by their name."""
        around = self._class_of(self.scope(call))
        return any(
            self.names(d.func if isinstance(d, ast.Call) else d)[1][-1:] == ["tool"]
            for one in (around.body if around else ())
            for d in getattr(one, "decorator_list", ())
        )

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
                # a name from another file is left out, since a baseline knows an agent by it
                value = bound[0].node if self._tree(bound[0].node) is self._module else None
            if name := self._text(value):
                agent.name, agent.named = name, True
                return
        scope = self.scope(call)
        while not isinstance(scope, ast.Module | Function | ast.ClassDef):
            scope = self.scope(scope)
        around = agent.name if isinstance(scope, ast.Module) else scope.name
        agent.name = self.name(self._variable.get(id(call), around).rpartition(".")[2])

    def _text(self, node: ast.AST | None) -> str | None:
        """The text of *node* as a name, on one line."""
        return " ".join(self.name(string(node, None) or "").split()) or None

    # ── The tools of an agent ──────────────────────────────────────

    def _collect(self, agent: PythonAgent, node: ast.AST, depth: int) -> None:
        """Add the tools *node* stands for: a list of them, a variable, a call or one tool."""
        self.spend()
        line = self.line(node)
        if depth > _MAX_DEPTH:
            agent.gap(f"the tools at line {line} are nested too deep", node)
            return
        when = before = self._when
        if AGAIN not in before:
            when |= self._sides.get(id(node), _NO_SIDE)
        # tools = tools + [search], or what stands on two sides of one if
        if (id(node), when) in self._taken or len(dict(when)) < len(when):
            return
        self._taken.add((id(node), when))
        self._when = when
        around, self._sides = self._sides, {}
        below: list[ast.AST] = []
        match node:
            case ast.Constant(value=None):
                pass
            case ast.List() | ast.Tuple() | ast.Set():
                below += node.elts
            case ast.Subscript(slice=key) if not isinstance(key, ast.Slice):
                self._collect_item(agent, node.value, key, [], depth)
            case ast.Starred() | ast.Await() | ast.NamedExpr() | ast.Subscript():
                below.append(node.value)
            case ast.BinOp():
                below += [node.left, node.right]
            case ast.BoolOp():
                self._one_of(
                    agent, node, [[v] for v in node.values], f"the list at line {line}", depth
                )
            case ast.IfExp():
                either = [[node.body], [node.orelse]]
                self._one_of(agent, node, either, f"the list at line {line}", depth)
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
                self._give(agent, self._tool(node, f"lambda at line {line}"))
            case ast.Name() | ast.Attribute():
                self._collect_name(agent, node, depth)
            case ast.Call():
                self._collect_call(agent, node, depth)
            case _:
                agent.gap(f"the tools at line {line} are not a plain list", node)
        for value in below:
            self._collect(agent, value, depth + 1)
        self._when, self._sides = before, around

    def _give(self, agent: PythonAgent, tool: PythonTool) -> None:
        agent.tools.append(tool)
        agent.when.setdefault(id(tool), {})[self._when] = None

    def _place(self, agent: PythonAgent, node: ast.expr, bound: Sequence[Bound], what: str) -> None:
        """Note on which sides each value of the name *node* is set, or put into its list."""
        here = self.around(node)
        made = [b for b in bound if b.kind == "value"]
        # where the list is made: one of a ``global`` in a function can only be a later one
        first = min(made, key=lambda b: b.block == _NOWHERE, default=None)
        once = self.around(first.node) if first else here
        # a global, a field, or a list made in a loop: it can be from the run before
        again = not first or first.block == _NOWHERE or once & self._loops
        if again and (not first or self._block[id(first.node)] not in here):
            once = {b for b in once if b not in here or self._fork.get(b) != 0}
        # what is added before a list that is always made comes from the turn before
        always = first and first.block != _NOWHERE and self._block[id(first.node)] in here
        made_at = first.at if first and always else (0, 0)
        placed = [b for b in bound if b.kind in ("value", "added")]
        for one in placed:
            in_turn = once - self._loops if one.at < made_at else once
            self._sides[id(one.node)] = sides = self.sides(one.node, in_turn)
            for fork, _ in sides:
                agent.choices.setdefault(fork, what)
        around = {id(b.node): self.around(b.node) for b in placed} if len(made) > 1 else {}
        for new in sorted(made, key=lambda b: b.at) if around else ():
            side, choice, news = self._block[id(new.node)], -id(new.node), self._sides[id(new.node)]
            if side in here:
                continue
            # its own choice: what it replaces is on side 0, what is added to it on side 1
            fork, other = self._fork.get(side, 0), self._across.get(side)
            agent.choices[choice] = agent.choices[_GONE[0]] = what
            agent.unsure.add(_GONE[0])
            for one in placed:
                self.spend()
                sides, blocks = self._sides[id(one.node)], around[id(one.node)]
                gone = side in blocks or (fork, side) in sides
                known = _NOWHERE not in (one.block, new.block)
                keeps = self._loops & around[id(new.node)] - once  # the next turn can add it to new
                if gone and side in self._jumped:  # or a break is before new
                    keeps = self._loops
                if one.at >= new.at:
                    more = {(choice, 1)} if known and side in blocks else set()
                elif one.at < made_at:
                    continue
                elif other and news - sides == {(fork, side)} and (known or one.kind == "value"):
                    more = {(fork, other)}  # it is replaced on this side
                elif not known or blocks & keeps:
                    continue
                else:
                    more = {_GONE if gone else (choice, 0)}
                self._sides[id(one.node)] = sides | more

    def _schema_name(self, node: ast.Dict) -> str | None:
        """The name in ``{"type": "function", "function": {"name": "x"}}``."""
        found: dict[object, str | None] = {}
        for one in self.nodes(node):
            for key, value in (
                zip(*(one.keys, one.values), strict=True) if isinstance(one, ast.Dict) else ()
            ):
                if isinstance(key, ast.Constant) and key.value in ("name", "type"):
                    found.setdefault(key.value, self._text(value))
        return found.get("name") or found.get("type")

    def _by_name(
        self, agent: PythonAgent, node: ast.expr, name: str, why: str = "only its name is given"
    ) -> None:
        name = self.name(name)
        if not (tool := self._made.get(id(node))):
            tool = PythonTool(name, self.line(node), gaps=[why])
            # else the type stands for the name in a schema, which was not read
            tool.place = name if name not in ("function", "custom") else None
            self._made[id(node)] = tool
        self._give(agent, tool)

    def _collect_name(self, agent: PythonAgent, node: ast.expr, depth: int) -> None:
        name = (self.names(node)[1] or ["the value"])[-1]
        bound = self._whole(node)
        self._place(agent, node, bound, f"'{name}'")
        lists = [b for b in bound if b.kind == "value" and not _is_empty(b.node)]
        if len(lists) > 1:  # if ADMIN: tools = [...]
            if any(b.loop for b in lists):
                agent.gap(f"'{name}' has more than one value", node)
            else:
                self._one_of(agent, node, [[b.node] for b in lists], f"'{name}'", depth)
            bound = [b for b in bound if b.kind != "value"]
            if not bound:
                return
        for one in bound:
            if one.loop in self._around:  # one agent for each turn of a loop
                agent.gap(f"'{name}' is another one in each turn of a loop", node)
            elif one.kind == "parameter":
                agent.gap(f"'{name}' comes from the caller", node)
            elif one.kind in ("value", "added"):
                if not _is_empty(one.node):
                    self._collect(agent, one.node, depth + 1)
                elif len(bound) == 1 and not (  # an early return of a list that is filled below
                    id(node) in self._returned
                    and one in (later := self.find(node, self.names(node)[1], here=False))
                    and len(later) > 1
                ):
                    agent.gap(f"'{name}' starts empty and is filled elsewhere", node)
            elif isinstance(one.node, Function) and _is_property(one.node):
                self._collect_returned(agent, node, one.node, name, depth)
            else:
                own = one.kind == "definition"
                self._give(agent, self._tool(one.node if own else node, name))
        if not bound:
            self._by_name(agent, node, name, "it is not defined in this file")

    def _collect_call(self, agent: PythonAgent, node: ast.Call, depth: int) -> None:
        base, parts = self.names(node.func)
        name = parts[-1] if parts else "tool"
        used = [b.node for b in self._whole(node.func) if b.kind == "definition"]
        if name == "get" and isinstance(node.func, ast.Attribute) and node.args and not used:
            self._collect_item(agent, node.func.value, node.args[0], node.args[1:], depth)
            return
        if name in _SAME_TOOLS and not used:
            same = [node.func.value] if isinstance(node.func, ast.Attribute) else node.args[-1:]
            if name == "dict":
                same += [k.value for k in node.keywords]
            if name == "values" and (items := self._items(agent, same[0])):
                same = [value for values in items.values() for value in values]
            for value in same:
                self._collect(agent, value, depth + 1)
            return
        for one in used:
            if isinstance(one, ast.ClassDef):
                tool = self._tool(one, name)
                # one of its objects can have another name, and all of them are one tool here
                named = any(k.arg is None or k.arg in _NAMES for k in node.keywords)
                if named or ((node.args or node.keywords) and not self._named_in(one)):
                    tool.place = None
                self._give(agent, tool)
            else:  # get_tools() and make_search_tool(index)
                self._collect_returned(agent, node, one, name, depth)
        if used:
            return
        for value in node.args:  # with_approval([search, share])
            if self._is_list(value):
                agent.gap(f"'{name}' may change its tools", node)
                self._collect(agent, value, depth + 1)
                return
        if isinstance(base, ast.Call) and name[:1].islower():  # Kit(db).get_tools()
            name = (self.names(base.func)[1] or [name])[-1]
        for value in (*node.args, *(k.value for k in node.keywords)):
            inner = self.names(value)[1]  # StructuredTool.from_function(search)
            if inner and any(b.kind == "definition" for b in self._whole(value)):
                name = inner[-1]
                break
        tool = self._tool(node, name)
        self._give(agent, tool)
        if tool.effects:
            return
        code = [k.value for k in node.keywords if k.arg in TAKES_CODE]
        for value in (*node.args, *code):  # function_tool(f), in a function that registers f
            if isinstance(value, ast.Name) and any(
                b.kind == "parameter" for b in self.find(value, [value.id])
            ):
                agent.gap(f"'{self.name(value.id)}' comes from the caller", value)

    def _collect_returned(
        self, agent: PythonAgent, node: ast.expr, function: ast.AST, name: str, depth: int
    ) -> None:
        returned = self.returned(function, (ast.Return,))
        yielded = self.returned(function, (ast.Yield, ast.YieldFrom))
        self._returned |= {id(v) for v in returned if isinstance(v, ast.Name)}
        for value in returned:
            self._place(agent, value, [Bound("value", value)], f"'{name}'")
        named = [{ast.dump(one) for one in _lists(value, self._is_list)} for value in returned]
        sure = bool(named and set.intersection(*named))  # of one list the sides are those of an if
        self._one_of(agent, node, [[value] for value in returned], f"'{name}'", depth, sure)
        for value in yielded:
            self._collect(agent, value, depth + 1)
        if not returned + yielded:
            agent.gap(f"'{name}' returns no tools that can be read", node)

    def _one_of(
        self,
        agent: PythonAgent,
        node: ast.expr,
        choices: Sequence[Sequence[ast.AST]],
        what: str,
        depth: int,
        sure: bool = True,
        own: int | None = None,
    ) -> None:
        """Add the tools of all *choices*, of which the agent gets one where *node* stands.

        Without *sure* the file does not show that each is taken, so what only some of them make
        possible is a gap. One of them, or of the first *own*, that has all the tools is enough.
        """
        before, sides = self._when, []
        agent.choices[id(node)] = what
        for i, values in enumerate(choices):
            if len(choices) > 1:
                self._when = before | {(id(node), i)}
            start = len(agent.tools)
            for value in values:
                self._collect(agent, value, depth + 1)
            sides.append({id(tool) for tool in agent.tools[start:]})
        self._when = before
        if not sure and set().union(*sides) not in sides[:own]:
            agent.unsure.add(id(node))

    def _collect_item(
        self,
        agent: PythonAgent,
        holder: ast.expr,
        key: ast.expr,
        default: list[ast.expr],
        depth: int,
    ) -> None:
        """Add what ``KIT[key]`` is: the tools under a fixed key, else those of one of the keys."""
        items = self._items(agent, holder)
        same, other = _under(items, self._key(key))
        for value in same if items else (holder, *default):
            self._collect(agent, value, depth + 1)
        if other:
            name = (self.names(holder)[1] or ["the value"])[-1]
            choices = [same, *other] if same else [*other, *([value] for value in default)]
            own = 1 if same and isinstance(self._key(key)[0], tuple) else None  # a member
            self._one_of(agent, holder, choices, f"'{name}'", depth, False, own)

    def _key(self, node: ast.expr) -> _Key:
        """What *node* is as a key. The same variable is the same key, a call never is."""
        if isinstance(node, ast.Constant):
            return node.value, "text"
        base, parts = self.names(node)
        if base:
            return id(node) if "Call(" in (text := ast.dump(node)) else text, None
        bound = self.find(node, parts)
        alone = len(bound) == 1 and self._variable.get(id(bound[0].node), parts[0]) == parts[0]
        if alone and isinstance(bound[0].node, ast.Constant) and len(parts) == 1:
            return bound[0].node.value, "name"  # USER = "user"
        # by what it is and not by its import, since two files can import it
        what = tuple((b.path or b.node, *parts[1 + b.passed :]) for b in bound)
        if len(bound) == 1 < len(what[0]) and isinstance(owner := bound[0].node, ast.ClassDef):
            name = ".".join(map(str, what[0][1:]))
            once = len(self.member(owner, name)) == 1 and not self.is_patched(owner, name)
            return (once and self._members(owner).get(name)) or (what, "name")
        # a class on two sides, or an attribute of a function, can have a second name for a value
        fixed = bound and all(
            b.kind == "import" or (b.kind, len(w)) == ("definition", 1)
            for b, w in zip(bound, what, strict=True)
        )
        return (what, "import") if fixed else ((*parts, what), None)

    def _items(self, agent: PythonAgent, holder: ast.expr, here: bool = True) -> _Items:
        """The values of a dict or a list by key. Empty if unsure."""
        self.spend()
        if isinstance(holder, ast.Subscript):  # SPECS["desk"]["tools"]
            same, other = _under(self._items(agent, holder.value), self._key(holder.slice))
            inner = [*([same] if same else []), *other]
            alone = len(inner) == 1 and len(inner[0]) == 1
            return self._items(agent, inner[0][0], False) if alone else {}
        bound = [Bound("value", holder)]
        if isinstance(holder, ast.Name | ast.Attribute):
            bound = self._whole(holder)
        what = f"'{(self.names(holder)[1] or ['the value'])[-1]}'"
        first = [b for b in bound if b.kind == "value"]
        if len(first) != 1 or any(b.loop for b in bound):
            return {}
        held = first[0].node
        if isinstance(held, ast.Name | ast.Attribute) and len(bound) == 1:
            return self._items(agent, held, False)
        put: dict[_Key, list[Bound]] = {}
        for by, node in ((b, b.node) for b in bound):
            pairs: list[tuple[_Key, ast.expr]] = []
            if isinstance(node, ast.List | ast.Tuple) and len(bound) == 1:
                if any(isinstance(value, ast.Starred) for value in node.elts):
                    return {}
                pairs = [((i, "text"), value) for i, value in enumerate(node.elts)]
            elif isinstance(node, ast.Dict) and None not in node.keys:  # as in {**OTHER}
                pairs = [
                    (self._key(k), v) for k, v in zip(node.keys, node.values, strict=True) if k
                ]
            elif isinstance(node, ast.Call) and _dotted(node.func)[1] == ["dict"]:
                pairs = [((k.arg, "text"), k.value) for k in node.keywords]
                if node.args or (None, "text") in dict(pairs):
                    return {}
            elif not _is_empty(node):
                return {}
            for key, value in pairs:
                if by.how == "set" and not key[1]:
                    key = id(value), None  # a variable can have changed since the last one
                one = by._replace(node=value, kind="value" if by.how == "set" else by.kind)
                put.setdefault(key, []).append(one)
        tree = self._tree(held)  # places of two files say nothing about each other
        at = self.moment(holder) if tree is self._tree(holder) else None
        around = self.around(holder) | {id(tree.body)}
        for values in put.values():
            if here:  # else it has another name now, and is used later
                values[:] = self._live(values, at, around)
            self._place(agent, holder, [*first, *values], what)
        return {key: [b.node for b in values] for key, values in put.items()}  # type: ignore[misc]

    def _tool(self, node: ast.AST, name: str) -> PythonTool:
        """The tool that a definition, a call or an imported name stands for."""
        if not (tool := self._made.get(id(node))):
            cut, self.cut = self.cut, False
            tool = PythonTool(self._stated_name(node) or name, self.line(node))
            self._made[id(node)] = tool
            read_tool(tool, node, self)
            # the steps to its name are counted apart, so that no finding is lost to them
            counted = self._steps, self._steps_of_agent
            self._steps, self._steps_of_agent = self._steps_of_names, 0
            with suppress(Exception):  # a limit, and then the name was not read
                tool.place = self._place_name(node, name)
            self._steps_of_names = self._steps
            self._steps, self._steps_of_agent = counted
            self.cut = cut
        return tool

    def _named_in(self, node: ast.AST) -> list[ast.AST]:
        """What a class sets as the ``name`` of its objects."""
        return [b.node for b in self._bound.get((id(node), "name"), ()) if b.kind == "value"]

    def _place_name(self, node: ast.AST, name: str) -> str | None:
        """The name that the code gives the tool, for the answers file; None if it was not read."""
        if isinstance(node, ast.ClassDef) and (own := self._named_in(node)):
            return self._text(own[0])
        # tool("x")(read) is the same as a decorator
        for call in getattr(node, "decorator_list", [node, getattr(node, "func", None)]):
            if isinstance(call, ast.Call):
                made = self.path(call.func).rpartition(".")[2]  # import Tool as LCTool
                made = made or (self.names(call.func)[1] or [""])[-1]
                named = [k.value for k in call.keywords if k.arg is None or k.arg in _NAMES]
                named += call.args[:1] if call is not node or made == "Tool" else []
                if named and (call is node or _MAKES_TOOL.fullmatch(made)):
                    return next(filter(None, map(self._text, named)), None)
        if isinstance(node, ast.Call):
            return self._wrapped_name(node) or self._ready_made(node.func, node)
        if isinstance(node, ast.Attribute) and node.attr.endswith("tools"):  # Kit(db).tools
            return self._ready_made(node)
        # the name of a definition, or of an import without its ``as``
        known = getattr(node, "name", None) or self.path(node).rpartition(".")[2] or name
        return None if isinstance(node, ast.Lambda) else known

    def _wrapped_name(self, node: ast.Call) -> str | None:
        """The name that *node* gives the one function it makes a tool of, or that of the function.

        Two tools of ``partial(read, "a")`` have one function and read two things, and any call
        but a known one can do the same with what else it is given.
        """
        calls = [node.func, node] if isinstance(node.func, ast.Call) else [node]
        makers = [o.path.removesuffix(".from_function") for o in self.origins(calls[0].func)]
        known = all(_MAKES_TOOL.fullmatch(path.rpartition(".")[2]) for path in makers)
        code = _handed(*calls)
        if len(code) != 1 or not (known or sum(len(c.args + c.keywords) for c in calls) == 1):
            return None
        names = {
            o.node.name if isinstance(o.node, Function) else None for o in self.origins(code[0])
        }
        texts = filter(None, map(self._text, node.args))  # the name, then the description
        return next(texts, names.pop() if len(names) == 1 else None)

    def _ready_made(self, func: ast.expr, *calls: ast.AST) -> str | None:
        """The class in ``FileReadTool()`` and ``kit.get_tools()``, unless it is given the code."""
        kit = func.value if isinstance(func, ast.Attribute) else func
        given = _handed(*calls, kit, *(b.node for b in self._whole(kit)))
        if any(isinstance(o.node, Function | ast.Lambda) for v in given for o in self.origins(v)):
            return None
        ends = self.origins(func)  # one without a path is a class of the file, or not defined in it
        paths = [o.path or getattr(o.node, "name", getattr(o.node, "id", "")) for o in ends]
        names = {found and found[1] for found in map(_READY_MADE.fullmatch, paths)}
        agent = self.names(func)[1][-1:] == ["as_tool"]
        return names.pop() if len(names) == 1 and not agent else None

    def _stated_name(self, node: ast.AST) -> str | None:
        """The name a tool states: ``@tool("x")``, ``Tool(name="x")``, ``name = "x"`` in a class."""
        for part in node.body if isinstance(node, ast.ClassDef) else ():
            match part:
                case (
                    ast.Assign(targets=[ast.Name(id="name")])
                    | ast.AnnAssign(target=ast.Name(id="name"))
                ):
                    return self._text(part.value)
        for call in getattr(node, "decorator_list", [node]):
            if not isinstance(call, ast.Call):
                continue
            made = (self.names(call.func)[1] or [""])[-1]
            # @tool("x") and Tool("x", ...), but not FileReadTool("notes.txt") or @deprecated("x")
            first = made == "Tool" if call is node else "tool" in made.lower()
            named = [k.value for k in call.keywords if k.arg in _NAMES]
            for value in (*named, *(call.args[:1] if first else ())):
                if name := self._text(value):
                    return name
        return None


def _handed(*nodes: ast.AST) -> list[ast.expr]:
    """What the calls among *nodes* are given that can be the code of a tool."""
    calls = [node for node in nodes if isinstance(node, ast.Call)]
    code = [k.value for call in calls for k in call.keywords if k.arg in TAKES_CODE]
    return [v for call in calls for v in call.args if not isinstance(v, ast.Constant)] + code


def _under(items: _Items, key: _Key) -> tuple[list[ast.expr], list[list[ast.expr]]]:
    """What stands under *key*, and what stands under each other key that can be the same."""
    same = [v for k, values in items.items() if k[0] == key[0] for v in values]
    sure = key[1] not in ("name", None) and (same or key[1] == "text")
    other = [v for k, v in items.items() if k[0] != key[0] and not (sure and k[1] == key[1])]
    return same, other if same or other else [*items.values()]


def _members(owner: ast.ClassDef) -> dict[str, _Key]:
    """The members of a class as keys, without those that can have the value of another one."""
    found: dict[str, ast.expr | None] = {}
    for one in owner.body:
        match one:
            case ast.Assign([ast.Name(name)], value) | ast.AnnAssign(ast.Name(name), _, value):
                found[name] = value
            case ast.FunctionDef(name) if owner.bases and re.match("__(new|eq)__|_gen", name):
                return {}
    bases = [_dotted(base)[1][-1:] for base in owner.bases]
    texts = {k: v.value for k, v in found.items() if isinstance(v, ast.Constant)}
    autos = {k: k for k, v in found.items() if "auto" in _dotted(getattr(v, "func", owner))[1]}
    if texts and bases in ([], [["str"], ["Enum"]], [["StrEnum"]]):  # equal to a text
        return {k: (str(v) if bases else v, "text") for k, v in texts.items()}
    kind = "text" if bases == [["Enum"]] else owner  # an Enum is equal to no text
    return {k: ((owner, v), kind) for k, v in (texts or autos).items()}


def _lists(value: ast.expr, is_list: Callable[[ast.AST], bool]) -> Iterator[ast.expr]:
    """The lists that *value* is, or is added up from."""
    left = [value]
    while left:
        match node := left.pop():
            case ast.BinOp(one, ast.Add(), other):
                left += [one, other]
            case ast.List(elts) | ast.Tuple(elts):
                left += [e.value for e in elts if isinstance(e, ast.Starred)]
                left += [e for e in elts if isinstance(node, ast.Tuple) and is_list(e)]
            case (
                ast.Subscript(one)
                | ast.ListComp(generators=[ast.comprehension(iter=one), *_])
                | ast.Call(ast.Attribute(one, "get" | "copy" | "values"))
                | ast.Call(ast.Name("list" | "tuple" | "sorted" | "set" | "reversed"), [one, *_])
            ):
                left.append(one)
            case ast.Call(args=args):  # dedupe(tools)
                left += [one for one in args if is_list(one)]
            case ast.Name() | ast.Attribute():
                yield node


def _is_empty(node: ast.AST) -> bool:
    match node:
        case ast.List(elts=[]) | ast.Dict(keys=[]):
            return True
        case ast.Call(func=ast.Name(id="list" | "dict" | "set" | "OrderedDict"), args=[]):
            return not node.keywords
        case ast.Call(func=ast.Name(id="defaultdict")):
            return len(node.args) < 2 and not node.keywords
    return False
