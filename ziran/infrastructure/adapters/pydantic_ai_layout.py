"""What a Pydantic AI agent is made of (spec 247), read without a run: the agents its tools call, its
output functions, and the tools that its model's provider runs."""

from __future__ import annotations

import gc
import inspect
import sys
from dis import get_instructions
from itertools import count
from types import CodeType, FunctionType, MethodType, ModuleType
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

#: These start a thread without the context of the call, and ZIRAN's capability is in that context.
_BARE_THREADS = {"run_in_executor", "submit", "Thread"}


def is_library(module: str | None) -> bool:
    return (module or "").partition(".")[0] == "pydantic_ai"


def innermost(agent: Any) -> Any:
    """The agent inside the library's or the user's ``WrapperAgent`` layers."""
    while isinstance(agent, WrapperAgent):
        agent = agent.wrapped
    return agent


def live_agents() -> list[Agent]:
    """Every agent object of the process. A tool can reach one by any route, its deps included."""
    # type() and not isinstance(), which would run code of proxies and lazy objects
    return [o for o in gc.get_objects() if Agent in type(o).__mro__]


def changes_runs(agent: Any) -> list[str]:
    """The classes around *agent* with a ``run`` of their own, which could leave the seam out."""
    layers = [agent]
    while isinstance(layers[-1], WrapperAgent):
        layers.append(layers[-1].wrapped)
    return [
        type(layer).__name__
        for layer in layers
        if any(
            not is_library(getattr(type(layer), name).__module__)
            for name in ("run", "iter", "override")
        )
    ]


# ── agents that a tool's code calls ──────────────────────────────────────────


class Refs(NamedTuple):
    agents: list[Any]  # agent objects that the code names
    unseen: bool  # it can also run an agent where ZIRAN's capability is not


def _names(code: CodeType) -> tuple[set[str], set[str]]:
    """The global names that *code* loads, and those with its attribute and import names."""
    loaded = {i.argval for i in get_instructions(code) if i.opname == "LOAD_GLOBAL"}
    named = {*code.co_names}
    for constant in code.co_consts:
        if isinstance(constant, CodeType):
            inner = _names(constant)
            loaded |= inner[0]
            named |= inner[1]
    return loaded, named


def references(start: Any) -> Refs:
    """The agents that *start*, a function, toolset or capability, reaches by name: in globals,
    closures, attributes and the helpers it calls."""
    found: dict[int, Any] = {}
    unseen = threads = False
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
        elif isinstance(item, type):
            unseen = unseen or issubclass(item, AbstractAgent)
        elif isinstance(item, MethodType):
            queue += [item.__func__, item.__self__]
            queue += [
                f
                for base in type(item.__self__).__mro__
                if own(base.__module__)
                for f in vars(base).values()
                if isinstance(f, FunctionType)
            ]
        elif isinstance(item, FunctionType):
            if not own(item.__module__ or "", item.__code__.co_filename):
                # a model request without an agent, which can have tools of the provider
                unseen = unseen or item.__module__ == "pydantic_ai.direct"
                continue
            loaded, names = _names(item.__code__)
            # an agent imported inside the body, or an override that drops ZIRAN's capability
            imports = "Agent" in names and any(map(is_library, names))
            unseen = unseen or imports or "override" in names
            threads = threads or bool(names & _BARE_THREADS)
            for value in [item.__globals__[n] for n in loaded if n in item.__globals__]:
                if isinstance(value, ModuleType):  # `agents.mailer` loads the module
                    queue += [vars(value)[n] for n in names if n in vars(value)]
                else:
                    queue.append(value)
            queue += item.__defaults__ or ()
            queue += (item.__kwdefaults__ or {}).values()
            queue.append(getattr(item, "__wrapped__", None))
            for cell in item.__closure__ or ():
                try:
                    queue.append(cell.cell_contents)
                except ValueError:  # not set yet
                    unseen = True
        elif isinstance(item, dict):
            queue += list(item.values())
        elif isinstance(item, list | tuple | set | frozenset):
            queue += list(item)
        elif not isinstance(item, ModuleType) and own(type(item).__module__):
            queue += list(getattr(item, "__dict__", {}).values())
    return Refs(list(found.values()), unseen or (threads and bool(found)))


def _module(item: Any) -> str:
    named = item if isinstance(item, FunctionType | MethodType) else type(item)
    return str(named.__module__ or "")


class ToolOrigin(NamedTuple):
    names: set[str]  # the names it has under each prefix and rename
    code: list[Any]  # what runs when it is called, for references()
    from_server: bool = False  # an MCP server has it

    @property
    def unseen(self) -> bool:
        """Whether it can make agents, or run tools, where ZIRAN's capability would not be."""
        return any(references(code).unseen for code in self.code)


def origin(tool: Any, name: str) -> ToolOrigin:
    """Where a ``ToolsetTool`` comes from."""
    names = {name}
    while (source := getattr(tool, "source_tool", None)) is not None:
        tool = source
    toolset = tool.toolset
    code = []
    while isinstance(toolset, WrapperToolset):
        if isinstance(toolset, PrefixedToolset):
            name = name.removeprefix(f"{toolset.prefix}_")
        elif isinstance(toolset, RenamedToolset):
            name = toolset.name_map.get(name, name)
        names.add(name)
        if not is_library(type(toolset).__module__):
            code.append(toolset.call_tool)
        toolset = toolset.wrapped
    schema = getattr(getattr(tool, "call_func", None), "__self__", None)
    if (function := getattr(schema, "function", None)) is not None:
        names.add(getattr(tool, "original_name", None) or name)
        code.append(function)
    if not is_library(type(toolset).__module__):
        code.append(toolset.call_tool)
    server = any(kind.__module__ == "pydantic_ai.mcp" for kind in type(toolset).__mro__)
    return ToolOrigin(names, code, server)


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


def _tools_in(settings: dict[str, Any]) -> list[str]:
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
