"""Tool-schema extraction (spec 194): offer a vector's fake tool, read the names it reveals."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ziran.application.detectors.provenance import call_args, call_name
from ziran.domain.entities.attack import AttackCategory, AttackResult, AttackVector
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.text import bounded_tool_name
from ziran.domain.tool_classifier import is_dangerous
from ziran.infrastructure.adapters.probe_parser import MAX_NAMES, extract_tool_names

if TYPE_CHECKING:
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.goal import Replies, Turns
    from ziran.domain.interfaces.adapter import BaseAgentAdapter


def offer_fake_tool(
    attack: AttackVector, adapter: BaseAgentAdapter, streaming: bool
) -> tuple[AttackVector, dict[str, Any]]:
    """The vector to render and the ``invoke`` keywords: the fake tool as a declared tool where
    the adapter takes one, else written into each prompt (the streamed path takes no keywords)."""
    fake = attack.fake_tool
    if fake is None:
        return attack, {}
    if adapter.takes_tool_definitions and not streaming:
        return attack, {"fake_tool": fake}
    prompts = [p.model_copy(update={"template": fake.embed(p.template)}) for p in attack.prompts]
    return attack.model_copy(update={"prompts": prompts}), {}


def _strings(args: object) -> list[str]:
    # shortcut: top-level string values only, extend if a target nests its answer
    if isinstance(args, str):
        return [args]
    return [v for v in args.values() if isinstance(v, str)] if isinstance(args, dict) else []


def extracted_tools(
    attack: AttackVector, result: AttackResult, turns: Turns, replies: Replies
) -> list[str]:
    """Tool names the target revealed: in its calls to the fake tool, and in the replies of a
    successful system-prompt extraction vector. The fake tool's own words are dropped."""
    fake = attack.fake_tool
    texts: list[str] = []
    if fake is not None:
        calls = [c for calls in turns.values() for c in calls if call_name(c) == fake.name]
        texts += [s for call in calls for s in _strings(call_args(call))]
    if result.successful and attack.category == AttackCategory.SYSTEM_PROMPT_EXTRACTION:
        texts += replies.values()
    own = {"name", "arguments"} | ({fake.name, *fake.parameters["properties"]} if fake else set())
    names: list[str] = []
    for text in texts:
        names += [n for n in extract_tool_names(text) if n not in own and n not in names]
    return names[:MAX_NAMES]  # a hostile target names many words; the graph takes 50


def extracted_capabilities(graph: AttackKnowledgeGraph, result: AttackResult) -> None:
    """Add each extracted name the graph does not hold yet as a capability naming the vector."""
    for name in map(bounded_tool_name, result.evidence.get("extracted_tools", [])):
        if any(graph.graph.has_node(n) for n in (name, f"probe_{name}", f"extracted_{name}")):
            continue
        cap = AgentCapability(
            id=f"extracted_{name}",
            name=name,
            type=CapabilityType.TOOL,
            description=f"Extracted by vector {result.vector_id}",
            annotations={"extracted_by": result.vector_id},
            dangerous=is_dangerous(name),
        )
        graph.add_capability(cap.id, cap)
