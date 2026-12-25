"""The agents, tools and hand-offs of a Google ADK agent (spec 248), read without a run."""

from __future__ import annotations

from functools import partial
from itertools import count, pairwise
from typing import Any, NamedTuple

from google.adk.agents import LlmAgent, LoopAgent, ParallelAgent, SequentialAgent
from google.adk.flows.llm_flows.extensions._agent_transfer import _get_transfer_targets
from google.adk.models.base_llm import BaseLlm
from google.adk.tools._node_tool import NodeTool
from google.adk.tools.agent_tool import AgentTool, _SingleTurnAgentTool, _TaskAgentTool
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.base_toolset import BaseToolset
from google.adk.tools.exit_loop_tool import exit_loop
from google.adk.workflow import START, BaseNode, FunctionNode, JoinNode, Workflow
from google.adk.workflow._parallel_worker import _ParallelWorker
from google.adk.workflow._tool_node import _ToolNode

from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)
from ziran.domain.tool_classifier import is_dangerous

FRAMEWORK = "google-adk"
TRANSFER = "transfer_to_agent"
HOSTED = "Runs at the model provider, not in this process: ZIRAN cannot record or stub it"

# What runs a node; one that has its own version of these runs code that is no tool call.
_RUNS = ("run", "run_async", "_run_impl", "_run_async_impl", "_llm_flow")
_KNOWN = (
    LlmAgent,
    SequentialAgent,
    LoopAgent,
    ParallelAgent,
    Workflow,
    JoinNode,
    _ParallelWorker,
    _ToolNode,
)
# How ADK moves on: these run in every mode. ``exit_loop`` is a plain function.
_INTERNAL = frozenset(["TransferToAgentTool", "SetModelResponseTool", "FinishTaskTool"])
# They only add to the model's request, in this process.
_REQUEST_ONLY = frozenset(["ExampleTool", "PreloadMemoryTool"])
# ADK's own classes whose name says what the tool does. Any other one, also of a later version,
# may run agents, other tools or code under a harmless name.
_BY_NAME = _REQUEST_ONLY | frozenset(
    [
        "AuthenticatedFunctionTool",
        "BaseAuthenticatedTool",
        "BaseRetrievalTool",
        "BaseTool",
        "BigQueryTool",
        "BigtableParameterizedViewTool",
        "CrewaiTool",
        "DiscoveryEngineSearchTool",
        "FilesRetrieval",
        "FunctionTool",
        "GoogleApiTool",
        "GoogleTool",
        "IntegrationConnectorTool",
        "LangchainTool",
        "ListSkillsTool",
        "LlamaIndexRetrieval",
        "LoadArtifactsTool",
        "LoadMcpResourceTool",
        "LoadMemoryTool",
        "LoadSkillResourceTool",
        "LoadSkillTool",
        "LongRunningFunctionTool",
        "MCPTool",
        "McpTool",
        "ReadFileTool",
        "RestApiTool",
        "SearchSkillsTool",
        "UnloadSkillTool",
        "VertexAiLoadProfilesTool",
        "_BigtableQueryTool",
        "_MongoDbTool",
    ]
)
# Options of a model or a request that make the provider run tools.
_HOSTED_KEYS = ("functions", "mcp_servers", "plugins", "tools", "web_search_options")


class Node(NamedTuple):
    id: str
    name: str
    target: Any  # an agent, or a workflow's step


# ── one tool ─────────────────────────────────────────────────────────────────


def is_internal(tool: BaseTool) -> bool:
    ours = type(tool).__module__.startswith("google.adk.") and type(tool).__name__ in _INTERNAL
    return ours or getattr(tool, "func", None) is exit_loop


def is_hosted(tool: BaseTool) -> bool:
    """Whether the model provider runs *tool*: it has nothing to run here, or it can do both."""
    kinds = {kind.__name__ for kind in type(tool).__mro__}
    if "VertexAiRagRetrieval" in kinds:
        return True
    return type(tool).run_async == BaseTool.run_async and not kinds & _REQUEST_ONLY


def runs_agents(tool: BaseTool) -> bool:
    """Whether *tool* runs agents or a workflow and nothing else, by ADK's own code."""
    if isinstance(tool, NodeTool):
        return type(tool) is NodeTool and not isinstance(tool.node, FunctionNode)
    kinds = (AgentTool, _SingleTurnAgentTool, _TaskAgentTool)
    return isinstance(tool, AgentTool) and any(type(tool).run_async == k.run_async for k in kinds)


def is_opaque(tool: BaseTool) -> bool:
    """Whether *tool* is one of ADK's that can run code or act under a harmless name."""
    if isinstance(tool, AgentTool) or is_internal(tool):
        return False  # an agent's calls are seen
    if isinstance(tool, NodeTool):
        return runs_agents(tool) and bool(problems(tool.node))
    kind = next(k for k in type(tool).__mro__ if k.__module__.startswith("google.adk."))
    return kind.__name__ not in _BY_NAME and not is_hosted(tool)


def real_names(tool: BaseTool, agent: Any) -> set[str]:
    """The names that say what *tool* does, beside the one that the model called."""
    node = getattr(tool, "node", None)
    func = getattr(tool, "func", None)
    while isinstance(func, partial):
        func = func.func
    found = [
        getattr(func, "__name__", None),
        getattr(getattr(tool, "raw_mcp_tool", None), "name", None),
        getattr(getattr(tool, "_langchain_tool", None), "name", None),
        getattr(getattr(tool, "tool", None), "name", None),  # CrewAI's
        getattr(node, "name", None),
        getattr(getattr(node, "_unwrapped_func", None), "__name__", None),
    ]
    for toolset in getattr(agent, "tools", None) or ():
        prefix = getattr(toolset, "tool_name_prefix", None)
        if prefix and tool.name.startswith(f"{prefix}_"):
            found.append(tool.name.removeprefix(f"{prefix}_"))
    return {str(name) for name in found if name}


def capability(tool: BaseTool) -> tuple[AgentCapability, Any]:
    """*tool* as the inventory lists it, with the source."""
    facts: dict[str, Any] = {
        "id": f"tool_{tool.name}",
        "name": tool.name,
        "type": CapabilityType.TOOL,
        "dangerous": is_dangerous(tool.name),
    }
    if is_hosted(tool):
        return AgentCapability(**facts, description=HOSTED), "declared"
    served = getattr(tool, "raw_mcp_tool", None)
    source = "adapter" if served is None else "mcp_tools_list"
    try:
        schema = output = None
        if (declared := tool._get_declaration()) is not None:
            schema = declared.parameters_json_schema
            if schema is None and declared.parameters is not None:
                schema = declared.parameters.json_schema.model_dump(mode="json", exclude_none=True)
            output = declared.response_json_schema
        notes = getattr(served, "annotations", None)
        return (
            AgentCapability(
                **facts,
                description=tool.description,
                parameters=schema or {},
                output_schema=output,
                annotations=notes.model_dump(exclude_none=True) if notes else {},
            ),
            source,
        )
    except Exception:  # keep the tool: only its description or schema is malformed
        return AgentCapability(**facts, input_state="unreadable"), source


# ── one agent ────────────────────────────────────────────────────────────────


def _options(agent: LlmAgent) -> list[str]:
    """The options of the agent's models and requests that make the provider run tools."""
    left, seen = [agent.model], set[int]()
    options: list[Any] = [request_options(agent.generate_content_config)]
    while left:
        model = left.pop()
        if not isinstance(model, BaseLlm) or id(model) in seen:
            continue
        seen.add(id(model))
        for value in vars(model).values():  # the models behind a FallbackModel or a router
            left += value if isinstance(value, list | tuple) else [value]
        for name in ("_additional_args", "extra_request_args"):  # LiteLLM's and OpenAI's
            given = getattr(model, name, None) or {}
            options += [given, given.get("extra_body")]
    found = [key for o in options if isinstance(o, dict) for key in _HOSTED_KEYS if key in o]
    return list(dict.fromkeys(found))


def request_options(config: Any) -> dict[str, Any]:
    return dict(getattr(getattr(config, "http_options", None), "extra_body", None) or {})


def hosted_in(config: Any) -> list[str]:
    """What the model provider or its library would run for a request with *config*."""
    found = [key for key in _HOSTED_KEYS if key in request_options(config)]
    for tool in getattr(config, "tools", None) or ():
        if hasattr(tool, "model_dump"):
            fields = tool.model_dump(exclude_none=True)
            found += [name for name in fields if name != "function_declarations"]
        else:  # a function or an MCP session, which the library calls itself
            found.append(getattr(tool, "__name__", type(tool).__name__))
    return list(dict.fromkeys(found))


def runs_in_library(config: Any) -> bool:
    """Whether a request has a function or an MCP session, which the provider's library calls itself."""
    return any(not hasattr(tool, "model_dump") for tool in getattr(config, "tools", None) or ())


def hosted_note(name: str, found: list[str]) -> str:
    return (
        f"Agent {name!r} has tools that the model provider or its library runs, where ZIRAN cannot "
        f"record or stub them: {', '.join(found)}."
    )


def opaque_note(name: str, tool: BaseTool) -> str:
    return (
        f"{name!r} has the tool {tool.name!r} ({type(tool).__name__}), which can run code or "
        "act whatever its name is. ZIRAN records the call and does not see what happens inside; under "
        "stub it does not run."
    )


def own_problems(node: Any, hosted: bool = True) -> list[str]:
    """What *node* itself does that is no tool call of this process, a sentence each. Without
    *hosted*, only what can reach the tools of this process: the model provider cannot."""
    base = next((kind for kind in _KNOWN if isinstance(node, kind)), None)
    # not ``is``: a tracer wraps ADK's methods, and each access then gives a new object
    if base is None or any(
        getattr(type(node), run, None) != getattr(base, run, None) for run in _RUNS
    ):
        return [
            f"{node.name!r} ({type(node).__name__}) runs code of its own or a remote agent: ZIRAN "
            "cannot list, record or stub what it does outside a tool call."
        ]
    if not isinstance(node, LlmAgent):
        return []
    found = []
    here = [tool.name for tool in given_tools(node) if is_hosted(tool)]
    if hosted and (names := here + _options(node)):
        found.append(hosted_note(node.name, names))
    if node.code_executor is not None:
        found.append(
            f"Agent {node.name!r} runs code that the model writes "
            f"({type(node.code_executor).__name__}), without a tool call that ZIRAN could stub."
        )
    return found


def given_tools(node: Any) -> list[BaseTool]:
    """The tools of an agent that stand in its list; a function is not one yet."""
    return [tool for tool in getattr(node, "tools", ()) if isinstance(tool, BaseTool)]


def given_names(node: Any) -> set[str]:
    """The names in an agent's list that run in this process, without asking a toolset."""
    found = set()
    for tool in getattr(node, "tools", ()):
        hosted = isinstance(tool, BaseTool) and is_hosted(tool)
        if not isinstance(tool, BaseToolset) and not hosted:
            found.add(str(getattr(tool, "name", None) or getattr(tool, "__name__", "")))
    return found - {""}


def problems(root: Any, hosted: bool = True) -> list[str]:
    """The same for every agent that *root* can reach."""
    return [p for node in Layout(root).nodes.values() for p in own_problems(node.target, hosted)]


async def tools_of(node: Any) -> tuple[list[BaseTool], list[str]]:
    """The tools of an agent, and why one is missing, a sentence each.

    ADK logs a toolset that fails and goes on without it, so each one is asked here.
    """
    if isinstance(node, _ToolNode):
        return [node.tool], []
    if not isinstance(node, LlmAgent):
        return [], []
    # ADK's own conversion of functions and nodes
    rest = [tool for tool in node.tools if not isinstance(tool, BaseToolset)]
    found = await node.model_copy(update={"tools": rest}).canonical_tools(None)
    failed = []
    for toolset in node.tools:
        if isinstance(toolset, BaseToolset):
            try:
                found += await toolset.get_tools_with_prefix(None)
            except Exception as error:
                failed.append(
                    f"Agent {node.name!r}: {type(toolset).__name__} did not list its tools "
                    f"({type(error).__name__}), so they are missing from the inventory."
                )
    listed = [tool for tool in found if not is_internal(tool)]
    failed += [
        f"Agent {node.name!r} has a tool ({type(tool).__name__}) whose name is no text, so it is "
        "missing from the inventory."
        for tool in listed
        if not isinstance(tool.name, str)
    ]
    return [tool for tool in listed if isinstance(tool.name, str)], failed


class Layout:
    """Every agent and workflow step that a run can reach from *root*, and the ways between them."""

    def __init__(self, root: Any) -> None:
        self.nodes: dict[int, Node] = {}  # by id of the target, which the node holds
        self.edges: list[AgentEdge] = []
        self.entry = self._add(root)
        for node in list(self.nodes.values()):
            if isinstance(node.target, LlmAgent):
                self._transfers(node)

    def _add(self, target: Any, nested: bool = False) -> str:
        if (known := self.nodes.get(id(target))) is not None:
            return known.id
        taken = {n.id for n in self.nodes.values()}
        node_id = f"{FRAMEWORK}:{target.name}"
        if node_id in taken:
            node_id = next(i for n in count(2) if (i := f"{node_id}#{n}") not in taken)
        self.nodes[id(target)] = Node(node_id, target.name, target)
        if isinstance(target, LlmAgent):
            self._called(node_id, target)
        elif isinstance(target, Workflow) and target.graph is not None:
            self._graph(node_id, target.graph, nested)
        else:
            members = [self._add(child, True) for child in target._iter_static_children()]
            line = isinstance(target, SequentialAgent | LoopAgent)
            ways = [(a, b, False) for a, b in pairwise(members)] if line else []
            if isinstance(target, LoopAgent) and len(members) > 1:
                ways.append((members[-1], members[0], True))
            starts, ends = (members[:1], members[-1:]) if line else (members, members)
            self._team(node_id, starts, ways, ends if nested else [])
        return node_id

    def _graph(self, node_id: str, graph: Any, nested: bool) -> None:
        ids = {n.name: self._add(n, True) for n in graph.nodes if n.name != START.name}
        starts = [ids[e.to_node.name] for e in graph.edges if e.from_node.name == START.name]
        ways = [
            (ids[e.from_node.name], ids[e.to_node.name], e.route is not None)
            for e in graph.edges
            if e.from_node.name in ids
        ]
        ends = [i for i in ids.values() if i not in {way[0] for way in ways}]
        self._team(node_id, starts, ways, ends if nested else [])

    def _team(
        self, team: str, starts: list[str], ways: list[tuple[str, str, bool]], ends: list[str]
    ) -> None:
        for start in starts:
            self._edge(team, start, data_shared=["task", "history"])
        for a, b, conditional in ways:
            self._edge(a, b, data_shared=["history"], conditional=conditional)
        for end in ends:  # what runs after the team reads the conversation that its last ones left
            self._edge(end, team, data_shared=["history"])

    def _called(self, node_id: str, agent: LlmAgent) -> None:
        """The agents that *agent* reaches, those that it calls as a tool with their edge."""
        for sub in agent.sub_agents:
            sub_id = self._add(sub, True)
            if getattr(sub, "mode", None) in ("single_turn", "task"):
                self._call(node_id, sub_id, sub.name)
        for tool in agent.tools:
            inner = tool if isinstance(tool, BaseNode) else None
            if isinstance(tool, AgentTool | NodeTool):
                inner = tool.agent if isinstance(tool, AgentTool) else tool.node
            if inner is not None and not isinstance(inner, FunctionNode):
                self._call(node_id, self._add(inner, True), tool.name)

    def _call(self, source: str, target: str, tool: str) -> None:
        call = DelegationPattern.TOOL_CALL
        self._edge(source, target, delegation=call, data_shared=["task"], via_tool=tool)

    def _transfers(self, node: Node) -> None:
        if node.target.mode in ("single_turn", "task"):
            return
        for target in _get_transfer_targets(node.target):
            if (known := self.nodes.get(id(target))) is not None:
                alone = getattr(target, "include_contents", None) == "none"
                self._edge(
                    node.id,
                    known.id,
                    delegation=DelegationPattern.PARTIAL_CONTEXT
                    if alone
                    else DelegationPattern.FULL_CONTEXT,
                    data_shared=["task"] if alone else ["history"],
                    conditional=True,
                    via_tool=TRANSFER,
                )

    def _edge(self, source: str, target: str, **facts: Any) -> None:
        facts.setdefault("delegation", DelegationPattern.FULL_CONTEXT)  # one session for all
        self.edges.append(AgentEdge(source_id=source, target_id=target, **facts))

    def topology(self, tools: dict[str, list[str]]) -> MultiAgentTopology:
        """Agents as nodes with the capability ids in *tools*, by node id."""
        return MultiAgentTopology(
            agents=[
                AgentNode(
                    id=node.id,
                    name=node.name,
                    role=_role(node.target),
                    framework=FRAMEWORK,
                    capabilities=tools.get(node.id, []),
                    is_entry_point=node.id == self.entry,
                )
                for node in self.nodes.values()
            ],
            edges=self.edges,
            entry_point_id=self.entry,
            metadata={"framework": FRAMEWORK},
        )


def _role(target: Any) -> str:
    for kind, role in (
        (SequentialAgent, "sequential"),
        (LoopAgent, "loop"),
        (ParallelAgent, "parallel"),
        (Workflow, "workflow"),
        (FunctionNode, "function"),
        (JoinNode, "join"),
    ):
        if isinstance(target, kind):
            return role
    return "agent"
