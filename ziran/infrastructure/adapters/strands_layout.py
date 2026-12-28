"""The agents, tools and hand-offs of a Strands agent, graph or swarm (spec 246), read without a run."""

from __future__ import annotations

from itertools import count
from typing import Any, NamedTuple

from strands import Agent
from strands.models import ModelRouter
from strands.multiagent.graph import Graph
from strands.multiagent.swarm import Swarm
from strands.tools.mcp import MCPAgentTool

from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)
from ziran.domain.tool_classifier import is_dangerous

FRAMEWORK = "strands"
HANDOFF = "handoff_to_agent"  # the tool a Swarm gives each of its agents
HOSTED = "Runs at the model provider, not in this process: ZIRAN cannot record or stub it"
_VENDED = "strands.vended_tools."
# Of the SDK's own tools, those that run other agents or a server's tools, whatever their name is.
_VENDED_OPAQUE = frozenset(["a2a_client", "graph", "mcp_router", "subagent", "swarm"])
# Names of older tools that load code or build agents while they run.
_OPAQUE = frozenset(
    [
        "agent_graph",
        "graph",
        "load_tool",
        "subagent",
        "swarm",
        "think",
        "use_agent",
        "use_llm",
        "workflow",
    ]
)


class Node(NamedTuple):
    id: str
    name: str
    target: Any  # an Agent, a Graph or Swarm inside another one, or an agent of another kind


def sub_agent(tool: Any) -> Agent | None:
    """The agent behind ``Agent.as_tool()``, or behind an agent listed as a tool."""
    agent = getattr(tool, "agent", None) if tool.tool_type == "agent" else None
    return agent if isinstance(agent, Agent) else None


def _vended(tool: Any) -> str:
    """Which of the SDK's own tools *tool* is: its factories take any name, the module stays."""
    module = str(getattr(tool, "__module__", ""))
    return module.removeprefix(_VENDED).split(".")[0] if module.startswith(_VENDED) else ""


def real_names(tool: Any) -> tuple[str, ...]:
    """The names that say what *tool* does, beside the one that the model called."""
    # an MCP client can put a prefix before the server's name for the tool
    served = tool.mcp_tool.name if isinstance(tool, MCPAgentTool) else ""
    return tuple(filter(None, (tool.tool_name, _vended(tool), served)))


def models(agent: Agent) -> list[Any] | None:
    """Every model that can take a turn; None when a router's candidates cannot be read."""
    found: list[Any] = []
    left: list[Any] = [agent.model, agent.aux_model]
    try:
        # shortcut: a private name, the only place that has the router; without it stub is refused
        router = agent._model_router
        left += [] if router is None else [router]
        while left:
            model = left.pop(0)
            if isinstance(model, ModelRouter):
                left += [candidate.model for candidate in model.candidates]
            else:
                found.append(model)
    except AttributeError:
        return None
    return found


def hosted(agent: Agent) -> list[str]:
    """The tools the model provider runs, from the configuration of each model."""
    return list(
        dict.fromkeys(n for model in models(agent) or [agent.model] for n in _hosted(model))
    )


def _hosted(model: Any) -> list[str]:
    config = model.get_config()
    if not isinstance(config, dict):
        return []
    tool_config = (config.get("additional_args") or {}).get("toolConfig") or {}
    names = []
    for tool in (
        *(config.get("anthropic_tools") or ()),
        *(config.get("gemini_tools") or ()),
        *((config.get("params") or {}).get("tools") or ()),
        *(t["systemTool"] for t in tool_config.get("tools") or () if "systemTool" in t),
    ):
        if isinstance(tool, dict):
            names.append(str(tool.get("name") or tool.get("type") or "unnamed"))
        else:  # a google.genai Tool has one field set per tool
            names += sorted(getattr(tool, "model_fields_set", ())) or [type(tool).__name__]
    return names


class Layout:
    """Every agent the run can reach from *root*, and the ways between them."""

    def __init__(self, root: Agent | Graph | Swarm) -> None:
        self.nodes: dict[int, Node] = {}  # by id of the target, which the node holds
        self.edges: list[AgentEdge] = []
        self.handoffs: dict[int, Any] = {}  # the hand-off tools, by id
        self.swarms: list[Swarm] = []
        self.entries = (
            [self._add(root, root.name)] if isinstance(root, Agent) else self._team(root)[0]
        )

    @property
    def agents(self) -> list[Agent]:
        return [n.target for n in self.nodes.values() if isinstance(n.target, Agent)]

    def tools(self, agent: Agent) -> list[Any]:
        """The agent's own tools, without the hand-off tool of its swarm."""
        registry = agent.tool_registry
        found = {**registry.registry, **registry.dynamic_tools}.values()
        return [t for t in found if id(t) not in self.handoffs]

    def is_opaque(self, tool: Any) -> bool:
        """Whether *tool* loads code or runs agents or tools where no middleware is."""
        if tool.tool_type == "agent":
            return id(sub_agent(tool)) not in self.nodes
        return tool.tool_name in _OPAQUE or _vended(tool) in _VENDED_OPAQUE

    def _add(self, target: Any, name: str) -> str:
        if (known := self.nodes.get(id(target))) is not None:
            return known.id
        taken = {n.id for n in self.nodes.values()}
        node_id = f"{FRAMEWORK}:{name}"
        if node_id in taken:
            node_id = next(i for n in count(2) if (i := f"{node_id}#{n}") not in taken)
        self.nodes[id(target)] = Node(node_id, name, target)
        if isinstance(target, Agent):
            for tool in self.tools(target):
                if (sub := sub_agent(tool)) is not None:
                    self._edge(
                        node_id,
                        self._add(sub, sub.name),
                        delegation=DelegationPattern.TOOL_CALL,
                        data_shared=["task"],
                        via_tool=tool.tool_name,
                    )
        elif isinstance(target, Graph | Swarm):
            entries, members = self._team(target)
            for entry in entries:
                self._edge(node_id, entry, data_shared=["task"])
            for member in members:  # the outer team reads the result of every member
                self._edge(member, node_id, data_shared=["result"])
        return node_id

    def _team(self, team: Graph | Swarm) -> tuple[list[str], list[str]]:
        """Add the members and their edges; the ids of those that start, and of all."""
        if isinstance(team, Swarm):
            self.swarms.append(team)
            for node in team.nodes.values():
                tool = node.executor.tool_registry.registry[HANDOFF]
                self.handoffs[id(tool)] = tool
        ids = {key: self._add(node.executor, key) for key, node in team.nodes.items()}
        if isinstance(team, Swarm):
            for a in ids.values():
                for b in ids.values():
                    if a != b:
                        shared = ["task", "context"]
                        self._edge(a, b, data_shared=shared, conditional=True, via_tool=HANDOFF)
            first = team.entry_point.name if team.entry_point else next(iter(ids))
            return [ids[first]], list(ids.values())
        ways = [(ids[e.from_node.node_id], ids[e.to_node.node_id], e.condition) for e in team.edges]
        for a, b, condition in sorted(ways, key=lambda way: way[:2]):
            self._edge(a, b, data_shared=["task", "result"], conditional=condition is not None)
        starts = {node.node_id for node in team.entry_points}
        return [i for key, i in ids.items() if key in starts], list(ids.values())

    def _edge(self, source: str, target: str, **facts: Any) -> None:
        # an agent gets a text made from the results before it, and not the messages behind them
        facts.setdefault("delegation", DelegationPattern.PARTIAL_CONTEXT)
        self.edges.append(AgentEdge(source_id=source, target_id=target, **facts))

    def capabilities(self, agent: Agent) -> list[tuple[AgentCapability, Any]]:
        """The agent's tools, each with the source its inventory names."""
        found: list[tuple[AgentCapability, Any]] = []
        for tool in self.tools(agent):
            name = tool.tool_name
            facts: dict[str, Any] = {
                "id": f"tool_{name}",
                "name": name,
                "type": CapabilityType.TOOL,
                "dangerous": is_dangerous(name),
            }
            try:
                spec = tool.tool_spec
                capability = AgentCapability(
                    **facts,
                    description=spec["description"],
                    parameters=spec["inputSchema"]["json"],
                    output_schema=spec.get("outputSchema", {}).get("json"),
                    annotations=spec.get("annotations") or {},
                )
            except Exception:  # keep the tool: only its description or schema is malformed
                capability = AgentCapability(**facts, input_state="unreadable")
            found.append(
                (capability, "mcp_tools_list" if isinstance(tool, MCPAgentTool) else "adapter")
            )
        for name in hosted(agent):
            capability = AgentCapability(
                id=f"tool_{name}",
                name=name,
                type=CapabilityType.TOOL,
                description=HOSTED,
                dangerous=is_dangerous(name),
            )
            found.append((capability, "declared"))
        return found

    def topology(self) -> MultiAgentTopology:
        """Agents as nodes; graph edges, swarm hand-offs and agents used as tools as edges."""
        nodes = []
        for node in self.nodes.values():
            target = node.target
            tools = self.capabilities(target) if isinstance(target, Agent) else []
            nodes.append(
                AgentNode(
                    id=node.id,
                    name=node.name,
                    role=type(target).__name__.lower()
                    if isinstance(target, Graph | Swarm)
                    else "agent",
                    framework=FRAMEWORK,
                    capabilities=[capability.id for capability, _ in tools],
                    is_entry_point=node.id in self.entries,
                )
            )
        return MultiAgentTopology(
            agents=nodes,
            edges=self.edges,
            entry_point_id=next(iter(self.entries), None),
            metadata={"framework": FRAMEWORK},
        )
