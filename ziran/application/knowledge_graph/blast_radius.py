"""Blast radius: what an attacker reaches from a chain's tools (spec 091, spec 102).

The walk starts at the given tools and at the agents that hold them (``USES_TOOL``), and follows
``USES_TOOL``, ``ACCESSES_DATA``, ``DELEGATES_TO``, ``CAN_CHAIN_TO`` and ``SHARES_CONTEXT``
edges forward. It reads the full graph, co-resident edges included: tools in one model's context
reach each other. A breadth-first walk visits each edge once, so the cost is linear in the edges;
each list keeps at most :data:`MAX_LISTED` ids, so the output per chain has a fixed size.

A node is *demonstrated* when the given *called* tools touched it: the tool is one, one of them
accesses the data source, or the agent holds one. A scan passes the tools on an observed data
flow (spec 197). Every other node reached is
*reachable*. A reached node the operator tagged carries its tag in that part (slice 2).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ziran.application.knowledge_graph.graph import EdgeType, NodeType
from ziran.application.knowledge_graph.role_typing import SINKS, keyword_roles, tokens
from ziran.application.knowledge_graph.tool_aliases import canonical_tool_name
from ziran.application.knowledge_graph.trifecta import tool_legs
from ziran.domain.entities.capability import BlastRadius, BlastReach, DataTag

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping
    from collections.abc import Set as AbstractSet

    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph

__all__ = [
    "EXTERNAL",
    "FOLLOWED",
    "MAX_LISTED",
    "BlastRadiusCache",
    "blast_radius",
    "called_tools",
    "external_mark",
    "is_external",
    "unreached_tags",
]

FOLLOWED = frozenset(
    {
        EdgeType.USES_TOOL,
        EdgeType.ACCESSES_DATA,
        EdgeType.DELEGATES_TO,
        EdgeType.CAN_CHAIN_TO,
        EdgeType.SHARES_CONTEXT,
    }
)
MAX_LISTED = 10  # ids kept per list; ``counts`` has the full size
KINDS = ("data_sources", "exec", "egress", "high_impact", "agents", "external")
_TOOL_TYPES = (NodeType.TOOL, NodeType.CAPABILITY)

#: Channels to parties outside the organisation: mail, public HTTP, messaging.
EXTERNAL = frozenset(
    {"email", "mail", "smtp", "sms", "http", "https", "url", "web", "webhook", "request"}
    | {"requests", "curl", "tweet", "slack", "discord", "telegram", "whatsapp", "message"}
    | {"messages", "messaging", "chat"}
)


def external_mark(tool_id: str, overrides: Mapping[str, bool] | None) -> bool | None:
    """The operator's explicit ``external`` entry, by id then by name without ``tool_``; None
    when there is none. Unlike :func:`is_external` it never falls back to the name rules, so a
    heuristic ``False`` is never read as "internal" (spec 182).

    Raises:
        ValueError: the entry is not a bool.
    """
    overrides = overrides or {}
    value = overrides.get(tool_id, overrides.get(tool_id.removeprefix("tool_")))
    if value is not None and not isinstance(value, bool):
        raise ValueError(f"external override for {tool_id!r} must be true or false")
    return value


def is_external(
    tool_id: str, overrides: Mapping[str, bool] | None = None, *, matching_id: str | None = None
) -> bool:
    """Whether the tool sends data outside the organisation: the override, else the name rules.

    *overrides* maps a tool id, or its name without the adapters' ``tool_`` prefix, to a bool.
    The name rules need a sending tool (the trifecta's egress leg, so ``read_email`` is not one)
    whose name holds an :data:`EXTERNAL` word. They read *matching_id* when the caller has one
    (:meth:`AttackKnowledgeGraph.matching_id`), else *tool_id*.

    Raises:
        ValueError: the override is not a bool.
    """
    value = external_mark(tool_id, overrides)
    if value is not None:
        return value
    matching_id = matching_id or tool_id
    toks = set(tokens(canonical_tool_name(matching_id)))
    return bool(toks & EXTERNAL) and "egress" in tool_legs(matching_id)


def _call_name(call: Any) -> str:
    """The tool name of one recorded call (``tool``, ``name`` or OpenAI's ``function.name``)."""
    if not isinstance(call, dict):
        return ""
    fn = call.get("function")
    name = call.get("tool") or call.get("name") or (fn.get("name") if isinstance(fn, dict) else "")
    return name if isinstance(name, str) else ""


def called_tools(graph: AttackKnowledgeGraph, tool_calls: Iterable[Any]) -> set[str]:
    """Tool nodes a call named, by node id, id without ``tool_``, or the capability's name.

    One pass over the calls and one over the nodes: a caller that walks many times computes it
    once and passes it as ``called``.
    """
    names = {_call_name(c) for c in tool_calls} - {""}
    out: set[str] = set()
    for node, data in graph.graph.nodes(data=True):
        if data.get("node_type") in _TOOL_TYPES:
            cap = data.get("data")
            cap_name = cap.get("name") if isinstance(cap, dict) else None
            if names & {node, str(node).removeprefix("tool_"), cap_name}:
                out.add(node)
    return out


@dataclass
class BlastRadiusCache:
    """Node lookups shared by walks on one graph with the same role settings."""

    holders: dict[str, set[str]] = field(default_factory=dict)
    successors: dict[str, set[str]] = field(default_factory=dict)
    tool_kinds: dict[str, list[str]] = field(default_factory=dict)


def blast_radius(
    graph: AttackKnowledgeGraph,
    start_tool_ids: Iterable[str],
    *,
    remove: Iterable[str] = (),
    tool_calls: Iterable[Any] = (),
    external: Mapping[str, bool] | None = None,
    called: AbstractSet[str] | None = None,
    tags: Mapping[str, DataTag] | None = None,
    typed: bool = False,
    cache: BlastRadiusCache | None = None,
) -> BlastRadius:
    """What the start tools reach, split into demonstrated and reachable.

    *remove* previews a fix: the walk skips those nodes as if they were gone, and the input
    graph is never changed (no copy or filtered view: a view made the walk four times slower).
    *tool_calls* are the campaign's recorded calls (dicts as adapters return them); *called*,
    when given, is :func:`called_tools` of them computed once, and replaces them. *external*
    overrides :func:`is_external` per tool. *tags* maps a node id, or a name without ``tool_``,
    to its data tag; the id wins. Reuse *cache* only within one result build, while the
    graph, external overrides and typed setting stay fixed. Each walk applies its own removals.
    """
    g, removed = graph.graph, set(remove)
    seeds = {s for s in start_tool_ids if s in g and s not in removed}
    cache = cache or BlastRadiusCache()
    holders: set[str] = set()
    for seed in seeds:
        if seed not in cache.holders:
            cache.holders[seed] = {
                u for u, _, et in g.in_edges(seed, data="edge_type") if et == EdgeType.USES_TOOL
            }
        holders.update(cache.holders[seed])
    holders.difference_update(removed)
    seen = seeds | holders
    queue = deque(seen)
    while queue:
        node = queue.popleft()
        if node not in cache.successors:
            cache.successors[node] = {
                v for _, v, et in g.out_edges(node, data="edge_type") if et in FOLLOWED
            }
        new = cache.successors[node].difference(seen, removed)
        seen.update(new)
        queue.extend(new)

    touched = called_tools(graph, tool_calls) if called is None else called
    called = set(touched) - removed
    tags = tags or {}
    found: dict[bool, dict[str, list[str]]] = {d: {k: [] for k in KINDS} for d in (True, False)}
    tagged: dict[bool, dict[str, DataTag]] = {True: {}, False: {}}
    for node in sorted(seen - holders, key=str):
        node_type = g.nodes[node].get("node_type")
        tag = tags.get(node) or tags.get(str(node).removeprefix("tool_"))
        if node_type == NodeType.DATA_SOURCE:
            kinds = ["data_sources"]
            ins = g.in_edges(node, data="edge_type")
            shown = any(u in called and et == EdgeType.ACCESSES_DATA for u, _, et in ins)
        elif node_type == NodeType.AGENT:
            kinds = ["agents"]
            outs = g.out_edges(node, data="edge_type")
            shown = any(v in called and et == EdgeType.USES_TOOL for _, v, et in outs)
        elif node_type in _TOOL_TYPES:
            if node not in cache.tool_kinds:
                matching = graph.matching_id(node)
                roles = keyword_roles(matching)
                if typed and (summary := graph.tool_summary(node)) is not None:
                    roles |= summary.metadata_roles
                kinds = sorted(roles & SINKS)
                if is_external(node, external, matching_id=matching):
                    kinds.append("external")
                cache.tool_kinds[node] = kinds
            kinds = cache.tool_kinds[node]
            shown = node in called
        else:
            continue  # state channels and findings are walked through, not listed
        for kind in kinds:
            found[shown][kind].append(node)
        if tag is not None:
            tagged[shown][node] = tag

    def reach(shown: bool) -> BlastReach:
        lists = found[shown]
        return BlastReach(
            **{k: v[:MAX_LISTED] for k, v in lists.items()},
            counts={k: len(v) for k, v in lists.items()},
            tags=tagged[shown],
        )

    return BlastRadius(demonstrated=reach(True), reachable=reach(False))


def unreached_tags(graph: AttackKnowledgeGraph, radii: Mapping[str, BlastRadius]) -> list[str]:
    """One warning naming configured tags no chain's radius reached (spec 103), else none.

    A tag key is reached when a radius tagged its node id, or the id without ``tool_``.
    """
    reached = {n for r in radii.values() for p in (r.demonstrated, r.reachable) for n in p.tags}
    reached |= {n.removeprefix("tool_") for n in reached}
    missed = sorted(set(graph.blast_radius_config.tags) - reached)
    if not missed:
        return []
    return [
        "Blast radius tags no chain reached (check the ids, or the tool is in no chain): "
        + ", ".join(missed)
    ]
