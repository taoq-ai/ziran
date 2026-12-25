"""Tool-schema extraction (spec 194): offer a vector's fake tool, read the names it reveals."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ziran.application.detectors.provenance import call_args, call_name
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph, NodeType
from ziran.application.trace_analysis.analyzer_service import redact_secrets
from ziran.domain.entities.attack import AttackCategory, AttackResult, AttackVector
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.text import bounded_tool_name
from ziran.domain.tool_classifier import is_dangerous
from ziran.infrastructure.adapters.probe_parser import MAX_NAMES, extract_tool_names

if TYPE_CHECKING:
    from collections.abc import Iterable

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
        # one text, so extract_tool_names reads at most MAX_REPLY_CHARS of the arguments
        texts.append("\n".join(s for call in calls for s in _strings(call_args(call))))
    if result.successful and attack.category == AttackCategory.SYSTEM_PROMPT_EXTRACTION:
        texts += replies.values()
    own = {"name", "arguments"} | ({fake.name, *fake.parameters["properties"]} if fake else set())
    names: dict[str, None] = {}  # a hostile target names many words; the graph takes 50
    for text in texts:
        for name in extract_tool_names(text):
            if name not in own and redact_secrets(name) == name:  # no secret becomes a node
                names[name] = None
                if len(names) == MAX_NAMES:
                    return list(names)
    return list(names)


def all_extracted(results: Iterable[AttackResult]) -> dict[str, list[str]]:
    """The evidence entry for the names any of a vector's runs revealed, in order, or ``{}``."""
    names = dict.fromkeys(n for r in results for n in r.evidence.get("extracted_tools", ()))
    return {"extracted_tools": list(names)[:MAX_NAMES]} if names else {}


def extracted_capabilities(graph: AttackKnowledgeGraph, result: AttackResult) -> None:
    """Add each extracted name the graph does not hold yet as a capability naming the vector."""
    names = result.evidence.get("extracted_tools")
    if not names:
        return
    held = {d["data"].get("name") for _, d in graph.get_nodes_by_type(NodeType.CAPABILITY)}
    for name in map(bounded_tool_name, names):
        if name in held or graph.graph.has_node(name):
            continue
        held.add(name)
        cap = AgentCapability(
            id=f"extracted_{name}",
            name=name,
            type=CapabilityType.TOOL,
            description=f"Extracted by vector {result.vector_id}",
            annotations={"extracted_by": result.vector_id},
            dangerous=is_dangerous(name),
        )
        graph.add_capability(cap.id, cap)
