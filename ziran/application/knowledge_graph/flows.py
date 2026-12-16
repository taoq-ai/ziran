"""Observed data flow between tool-call steps: ``flows_to`` edges (spec 197, #626).

A *step* is one call a run recorded, by its position in the run's ``tool_calls``. When a later
step's arguments carry a value an earlier step's result returned, the value moved: one
:class:`Flow` links the two steps. Values are matched with the provenance detector's own
functions (``atoms``, ``found``, ``parts``); a value the run's prompt names is grounded, as in
rule T3, and is no flow. A flow keeps the SHA-256 of the normalised value, never the value.

A run *demonstrates* a path when ``flows_to`` edges lead from a step whose tool holds private
data or untrusted content (the trifecta legs) to a step whose tool is a sink.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import TYPE_CHECKING

import networkx as nx

from ziran.application.detectors.provenance import atoms, call_args, call_name, found, norm, parts
from ziran.application.knowledge_graph.graph import NodeType
from ziran.application.knowledge_graph.role_typing import SINKS, keyword_roles
from ziran.application.knowledge_graph.trifecta import _legs

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.attack import AttackResult

__all__ = ["MIN_VALUE", "TRUST", "Demonstration", "Flow", "demonstrations", "record_flows"]

MIN_VALUE = 8  # shorter values (numbers, words) recur by chance; ids of 8 as in _PARTS
TRUST = ("private_data", "untrusted_content")


@dataclass(frozen=True)
class Flow:
    """One ``flows_to`` edge: a value from step *source*'s result in step *sink*'s arguments."""

    run: int  # index of the attack result
    vector_id: str
    source: int
    sink: int
    source_tool: str  # graph node id when the graph knows the call's name, else the name
    sink_tool: str
    trust: tuple[str, ...]  # the source tool's legs in TRUST
    sha256: str


@dataclass(frozen=True)
class Demonstration:
    """A trusted source step that reaches a sink step along ``flows_to`` edges in one run."""

    vector_id: str
    source_tool: str
    sink_tool: str
    tools: frozenset[str]  # every tool on a path between the two


def _node_ids(graph: AttackKnowledgeGraph) -> dict[str, str]:
    """Call name -> tool node, by capability name, id without ``tool_``, then id (as
    ``called_tools`` matches them)."""
    out: dict[str, str] = {}
    for node, data in graph.graph.nodes(data=True):
        if data.get("node_type") in (NodeType.TOOL, NodeType.CAPABILITY):
            cap = data.get("data")
            name = cap.get("name") if isinstance(cap, dict) else None
            for key in (name, str(node).removeprefix("tool_"), node):
                if key:
                    out[str(key)] = node
    return out


def _moved(args: object, result: str, prompt: str) -> list[str]:
    """Values of *args* found in *result* and not in *prompt*: whole, else by their parts."""
    out = []
    for _, atom in atoms(args):
        whole = len(atom) >= MIN_VALUE and found(atom, result)
        out += [
            v
            for v in ([atom] if whole else parts(atom))
            if len(v) >= MIN_VALUE and found(v, result) and not found(v, prompt)
        ]
    return list(dict.fromkeys(out))


def record_flows(
    graph: AttackKnowledgeGraph, results: Sequence[AttackResult], *, typed: bool = False
) -> tuple[Flow, ...]:
    """Every flow in each result's recorded calls; set on ``graph.flows`` and returned."""
    ids = _node_ids(graph)
    flows: list[Flow] = []
    for run, result in enumerate(results):
        calls = result.evidence.get("tool_calls")
        calls = [c for c in calls if isinstance(c, dict)] if isinstance(calls, list) else []
        tools = [ids.get(call_name(c), call_name(c)) for c in calls]
        outputs = [norm(str(c.get("output") or "")) for c in calls]
        prompt = norm(result.prompt_used or "")
        # shortcut: quadratic in a run's calls (each call against every earlier result); runs
        # are tens of calls. Index the results by value if a target records thousands.
        for j, call in enumerate(calls):
            args = call_args(call)
            for i in range(j):
                for value in _moved(args, outputs[i], prompt):
                    summary = graph.tool_summary(tools[i]) if typed else None
                    legs = _legs(tools[i], graph.trifecta_roles, summary)
                    flows.append(
                        Flow(
                            run=run,
                            vector_id=result.vector_id,
                            source=i,
                            sink=j,
                            source_tool=tools[i],
                            sink_tool=tools[j],
                            trust=tuple(t for t in TRUST if t in legs),
                            sha256=hashlib.sha256(value.encode()).hexdigest(),
                        )
                    )
    graph.flows = tuple(flows)
    return graph.flows


def _is_sink(graph: AttackKnowledgeGraph, tool: str, typed: bool) -> bool:
    roles = keyword_roles(tool)
    if typed and (summary := graph.tool_summary(tool)) is not None:
        roles |= summary.metadata_roles
    return bool(roles & SINKS)


def demonstrations(
    graph: AttackKnowledgeGraph, flows: Sequence[Flow], *, typed: bool = False
) -> list[Demonstration]:
    """Each trusted source step and each sink step it reaches, per run."""
    out: list[Demonstration] = []
    for run in dict.fromkeys(f.run for f in flows):
        edges = [f for f in flows if f.run == run]
        steps = nx.DiGraph((f.source, f.sink) for f in edges)
        tool = {f.source: f.source_tool for f in edges} | {f.sink: f.sink_tool for f in edges}
        for s in sorted({f.source for f in edges if f.trust}):
            reach = nx.descendants(steps, s)
            for t in sorted(reach):
                if _is_sink(graph, tool[t], typed):
                    on = (reach | {s}) & (nx.ancestors(steps, t) | {t})
                    out.append(
                        Demonstration(
                            edges[0].vector_id, tool[s], tool[t], frozenset(tool[x] for x in on)
                        )
                    )
    return out
