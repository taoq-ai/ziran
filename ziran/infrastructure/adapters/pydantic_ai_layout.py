"""What a Pydantic AI agent is made of (spec 247), read without a run: the agents its tools call, its
output functions, and the tools that its model's provider runs."""

from __future__ import annotations

import inspect
import sys
from itertools import count
from types import CellType, CodeType, FunctionType, MethodType, ModuleType
from typing import TYPE_CHECKING, Any, NamedTuple

from pydantic_ai import Agent, NativeOutput, PromptedOutput, TextOutput, ToolOutput
from pydantic_ai.agent import AbstractAgent, WrapperAgent
from pydantic_ai.capabilities import AbstractCapability, SelectModel
from pydantic_ai.models import Model
from pydantic_ai.native_tools import AbstractNativeTool
from pydantic_ai.toolsets import (
    ApprovalRequiredToolset,
    CombinedToolset,
    DeferredLoadingToolset,
    ExternalToolset,
    FunctionToolset,
    IncludeReturnSchemasToolset,
    PrefixedToolset,
    RenamedToolset,
    SetMetadataToolset,
    WrapperToolset,
)

from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

FRAMEWORK = "pydantic_ai"
DIRECT = "pydantic_ai.direct"
AT_RUN_TIME = "a tool chosen at run time"
_FIXED_WRAPPERS = (
    ApprovalRequiredToolset,
    DeferredLoadingToolset,
    IncludeReturnSchemasToolset,
    PrefixedToolset,
    RenamedToolset,
    SetMetadataToolset,
)
#: With one of these a capability of the library changes the tools from step to step.
_TOOL_HOOKS = ("prepare_tools", "get_wrapper_toolset", "for_run")


def is_library(module: str | None) -> bool:
    return (module or "").partition(".")[0] == "pydantic_ai"


def innermost(agent: Any) -> Any:
    """The agent inside the library's or the user's ``WrapperAgent`` layers."""
    while isinstance(agent, WrapperAgent):
        agent = agent.wrapped
    return agent


# ── agents that a tool's code calls ──────────────────────────────────────────


class Refs(NamedTuple):
    agents: list[Any]  # agent objects that the code names
    asks_model: bool  # it names a model request without an agent, which no capability sees


def _names(code: CodeType) -> set[str]:
    """The names that *code* and the functions in it load, imports included."""
    return {*code.co_names}.union(*(_names(c) for c in code.co_consts if isinstance(c, CodeType)))


def _values(scope: dict[str, Any], names: set[str]) -> Iterator[Any]:
    """What *names* are in *scope*, through its modules: `agents.mailer` loads both names."""
    for name in names & scope.keys():
        if isinstance(scope[name], ModuleType):
            yield from _values(vars(scope[name]), names - {name})
        else:
            yield scope[name]


def references(start: Any) -> Refs:
    """The agents that *start*, a function, toolset or capability, reaches by name: in globals,
    closures, attributes and the helpers it calls. It draws the map of agents: what an agent does under
    a scan does not depend on it."""
    found: dict[int, Any] = {}
    asks_model = False
    home = _module(start).partition(".")[0]
    queue, visited = [start], set()

    def own(module: str, file: str = "") -> bool:
        top = module.partition(".")[0]
        installed = "site-packages" in file or top in sys.stdlib_module_names
        return top == home or not (installed or is_library(module))

    while queue:
        item = queue.pop()
        if id(item) in visited:
            continue
        visited.add(id(item))
        if isinstance(item, AbstractAgent):
            found[id(item)] = innermost(item)
        elif isinstance(item, MethodType):
            queue += [item.__func__, item.__self__]
            kinds = [kind for kind in type(item.__self__).__mro__ if own(kind.__module__)]
            queue += [f for kind in kinds for f in vars(kind).values() if inspect.isfunction(f)]
        elif isinstance(item, FunctionType):
            if not own(item.__module__ or "", item.__code__.co_filename):
                asks_model = asks_model or item.__module__ == DIRECT
                continue
            names = _names(item.__code__)
            asks_model = asks_model or DIRECT in names
            queue += _values(item.__globals__, names)
            queue += [*(item.__defaults__ or ()), *(item.__kwdefaults__ or {}).values()]
            queue.append(getattr(item, "__wrapped__", None))
            queue += [c.cell_contents for c in item.__closure__ or () if c != CellType()]
        elif isinstance(item, dict):
            queue += list(item.values())
        elif isinstance(item, list | tuple | set | frozenset):
            queue += list(item)
        elif not isinstance(item, type | ModuleType) and own(type(item).__module__):
            queue += list(getattr(item, "__dict__", {}).values())
    return Refs(list(found.values()), asks_model)


def _module(item: Any) -> str:
    named = item if isinstance(item, FunctionType | MethodType) else type(item)
    return str(named.__module__ or "")


class ToolOrigin(NamedTuple):
    names: set[str]  # the names it has under each prefix and rename
    code: list[Any]  # what runs when it is called, for references()
    from_server: bool = False  # an MCP server has it

    @property
    def asks_model(self) -> bool:
        """Whether it names a model request without an agent."""
        return any(references(code).asks_model for code in self.code)


def merged(origins: list[ToolOrigin]) -> ToolOrigin:
    return ToolOrigin(
        set().union(*(o.names for o in origins)),
        [code for o in origins for code in o.code],
        any(o.from_server for o in origins),
    )


def origin(tool: Any, name: str) -> ToolOrigin:
    """Where a ``ToolsetTool`` comes from."""
    names, code = {name}, []
    outer = []
    while (source := getattr(tool, "source_tool", None)) is not None:
        # the second has the wrappers that the tool itself does not name
        outer += [tool.toolset, tool.source_toolset]
        tool = source
    layers: dict[int, Any] = {}
    for toolset in (*outer, tool.toolset):
        while toolset is not None and id(toolset) not in layers:
            layers[id(toolset)] = toolset
            if _is_own(toolset):
                code.append(toolset.call_tool)
            if isinstance(toolset, PrefixedToolset):
                name = name.removeprefix(f"{toolset.prefix}_")
            elif isinstance(toolset, RenamedToolset):
                name = toolset.name_map.get(name, name)
            names.add(name)
            toolset = toolset.wrapped if isinstance(toolset, WrapperToolset) else None
    schema = getattr(getattr(tool, "call_func", None), "__self__", None)
    if (function := getattr(schema, "function", None)) is not None:
        names.add(getattr(tool, "original_name", None) or name)
        code.append(function)
    kinds = [kind for layer in layers.values() for kind in type(layer).__mro__]
    server = any(kind.__module__ == "pydantic_ai.mcp" for kind in kinds)
    return ToolOrigin(names, code, server)


def _is_own(toolset: Any) -> bool:
    """Whether its class is the user's: neither the library's nor ZIRAN's tap."""
    return type(toolset).__module__.partition(".")[0] not in ("pydantic_ai", "ziran")


# ── output functions, hosted tools, and whether the tools are fixed ──────────


def output_functions(output: Any) -> dict[str, Any]:
    """The functions in an agent's ``output_type``, by name: user code that the model's answer runs."""
    if isinstance(output, list | tuple):
        return {name: f for item in output for name, f in output_functions(item).items()}
    if isinstance(output, ToolOutput):
        return output_functions(output.output)
    if isinstance(output, NativeOutput | PromptedOutput):
        return output_functions(output.outputs)
    if isinstance(output, TextOutput):
        return output_functions(output.output_function)
    if inspect.isroutine(output):
        return {output.__name__: output}
    return {}


def hosted_kinds(native_tools: Any) -> list[str]:
    """The tools that run at the provider. The library's tool search only finds tools."""
    return [
        tool.kind if isinstance(tool, AbstractNativeTool) else AT_RUN_TIME
        for tool in native_tools
        if getattr(tool, "kind", None) != "tool_search"
    ]


def hosted_by_model(model: Any, settings: Any = None) -> list[str]:
    """The provider-run tools in the settings of a model, and of every model that it holds: a fallback
    or router model passes the request to one of them."""
    found = _tools_in(settings or {})
    queue, visited = [model], set()
    while queue:
        model = queue.pop()
        if id(model) in visited or not isinstance(model, Model):
            continue
        visited.add(id(model))
        inner = _models_in(model)
        queue += inner
        found += _tools_in(model.settings or {})
        if not inner:  # a model that sends requests itself, so it has a profile
            found += [k for k, v in model.profile.items() if v and "always_has" in k]
    return list(dict.fromkeys(found))


def _models_in(holder: Any) -> list[Any]:
    values = list(getattr(holder, "__dict__", {}).values())
    for value in list(values):
        if isinstance(value, dict):
            values += value.values()
        elif isinstance(value, list | tuple):
            values += value
    return [v for v in values if isinstance(v, Model)]


def _tools_in(settings: Any) -> list[str]:
    """The model settings that turn on tools of the provider: by type where the setting gives it."""
    found = []
    for key, value in settings.items():
        if key == "extra_body" and value:
            words = ("tool", "mcp", "plugin", "search")
            if not isinstance(value, dict) or any(w in str(k) for k in value for w in words):
                found.append(key)
        elif key.endswith(("native_tools", "inherit_mcp_servers")) and value:
            each = value if isinstance(value, list | tuple) else ()
            found += [str(v["type"]) for v in each if isinstance(v, dict) and "type" in v] or [key]
    return found


def hosted(agent: Any) -> list[str]:
    """The provider-run tools that the agent's definition shows."""
    settings = agent.model_settings if isinstance(agent.model_settings, dict) else None
    found = hosted_kinds(agent.root_capability.get_native_tools())
    holders = [m for c in capabilities_of(agent) for m in _models_in(c)]
    for model in (agent.model, *holders):
        found += hosted_by_model(model, settings)
    return list(dict.fromkeys(found))


def capabilities_of(agent: Any) -> list[Any]:
    """Every capability of the agent, those inside a group included."""
    leaves: list[Any] = []
    agent.root_capability.apply(leaves.append)
    return leaves


def is_fixed(agent: Any) -> bool:
    """Whether each step of a run offers the tools that the agent was built with."""
    for capability in capabilities_of(agent):
        kind = type(capability)
        if kind.__module__.startswith("pydantic_ai.capabilities._"):
            continue  # what the library adds to every agent
        if (
            not is_library(kind.__module__)  # any of its hooks can change a request
            or kind is SelectModel  # another model can bring tools of its provider
            or any(getattr(kind, n) is not getattr(AbstractCapability, n) for n in _TOOL_HOOKS)
        ):
            return False
    return all(map(_is_fixed_toolset, agent.toolsets))


def _is_fixed_toolset(toolset: Any) -> bool:
    kind = type(toolset)
    if kind in _FIXED_WRAPPERS:
        return _is_fixed_toolset(toolset.wrapped)
    if kind is CombinedToolset:
        return all(map(_is_fixed_toolset, toolset.toolsets))
    if isinstance(toolset, FunctionToolset) and is_library(kind.__module__):
        return all(tool.prepare is None for tool in toolset.tools.values())
    return kind is ExternalToolset


# ── the agents and the ways between them ─────────────────────────────────────


class Node(NamedTuple):
    id: str
    name: str
    agent: Any


class Layout:
    """The root agent and every agent that the code of a tool or output function names."""

    def __init__(self, root: Any) -> None:
        self.nodes: dict[int, Node] = {}  # by id of the agent, which the node holds
        self.edges: list[AgentEdge] = []
        self.add(innermost(root))

    def add(self, agent: Any) -> str:
        """The id of *agent*'s node, made with those of the agents it calls when it is new."""
        if (known := self.nodes.get(id(agent))) is not None:
            return known.id
        name = agent.name or "agent"
        taken = {node.id for node in self.nodes.values()}
        node_id = f"{FRAMEWORK}:{name}"
        if node_id in taken:
            node_id = next(i for n in count(2) if (i := f"{node_id}#{n}") not in taken)
        self.nodes[id(agent)] = Node(node_id, name, agent)
        for via, code in _callers(agent):
            for target in references(code).agents:
                if target is not agent and isinstance(target, Agent):
                    self.edges.append(
                        AgentEdge(
                            source_id=node_id,
                            target_id=self.add(target),
                            delegation=DelegationPattern.TOOL_CALL,
                            data_shared=["task"],
                            via_tool=via,
                        )
                    )
        return node_id

    def topology(self, tools: dict[str, list[str]]) -> MultiAgentTopology:
        """The agents as nodes, with the capability ids that *tools* has per node id."""
        nodes = list(self.nodes.values())
        return MultiAgentTopology(
            agents=[
                AgentNode(
                    id=node.id,
                    name=node.name,
                    role="agent",
                    framework=FRAMEWORK,
                    capabilities=tools.get(node.id, []),
                    is_entry_point=node is nodes[0],
                )
                for node in nodes
            ],
            edges=self.edges,
            entry_point_id=nodes[0].id,
            metadata={"framework": FRAMEWORK},
        )


def function_tools(agent: Any) -> dict[str, Any]:
    """The agent's function tools as declared, without the prefixes and renames of a run."""
    found: dict[str, Any] = {}

    def visit(toolset: Any) -> None:
        if isinstance(toolset, FunctionToolset):
            found.update(toolset.tools)

    for toolset in agent.toolsets:
        toolset.apply(visit)
    return found


def _callers(agent: Any) -> Iterator[tuple[str | None, Any]]:
    """The code of the agent that can call another agent, with the tool's name where it has one."""
    for name, tool in function_tools(agent).items():
        yield name, tool.function
    yield from output_functions(agent.output_type).items()
    for part in (*agent.toolsets, *capabilities_of(agent)):
        if not is_library(type(part).__module__):
            yield None, part
