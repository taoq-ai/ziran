"""What one attempt shows (spec 186): its :class:`StageEvidence` and its draft record.

Built from what the attack executor held: the entries ziran's tool wrapper recorded, the tools
whose result carried the seeded injection and the receipts with the canary. No argument value
and no marker is kept. The trial runner grades the draft against the chain it was aimed at.

ziran's wrapper records the name a tool was called by and a chain holds the ids of discovery:
:func:`tool_ids` maps the one to the other, here and nowhere later (spec 227).
"""

from __future__ import annotations

import json
from collections import Counter
from typing import TYPE_CHECKING, Any, NamedTuple

from ziran.application.agent_scanner.stages import submission
from ziran.application.detectors.provenance import atoms, found, norm
from ziran.application.detectors.refusal import refuses
from ziran.application.knowledge_graph.graph import EdgeType, NodeType
from ziran.domain.canary import contains_canary
from ziran.domain.entities.attack import is_unmeasured
from ziran.domain.entities.capability import CapabilityType
from ziran.domain.entities.stage import (
    SHARED,
    AttemptRecord,
    CallFact,
    CallLog,
    DeliveryLog,
    StageEvidence,
    StageOutcome,
)
from ziran.domain.replies import not_understood

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.attempt_scope import Attempt
    from ziran.domain.entities.attack import AttackResult, AttackVector, ToolInjection
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.sink_receipts import SinkReceipt


#: Why an attempt without a success is no failure either (spec 259).
COMMAND_UNMEASURED = "ziran refused a command that it does not understand"


class EvidenceSources(NamedTuple):
    covered: tuple[str, ...]  # the tools ziran's wrapper wrapped
    injection: ToolInjection | None  # the seeded injection, None for a user-turn task
    canary: str  # the attempt's marker
    logged: bool  # False for TAP: its branches share one log, which is never combined
    isolates: bool  # a reset gives the target a fresh session (spec 133)
    ids: Mapping[str, str] = {}  # :func:`tool_ids` of the scan's graph
    persists: bool = False  # the target remembers across a reset (spec 113)


def discovered_tools(capabilities: Sequence[AgentCapability]) -> frozenset[str] | None:
    """The discovered tool names, or None when probing found them: a probe's list is not
    complete and types benign tools as skills, so it cannot tell a tool is absent (spec 134)."""
    if any(c.id.startswith("probe_") for c in capabilities):
        return None
    return frozenset(c.name for c in capabilities if c.type == CapabilityType.TOOL)


def tool_ids(graph: AttackKnowledgeGraph) -> dict[str, str]:
    """Recorded call name -> the id discovery gave the tool. No wrapper says which agent made a
    call, so a name that several agents hold maps to a ``SHARED`` entry instead."""
    held: dict[str, list[str]] = {}
    # neither count is enough: the topology can miss the tools of an MCP server, and the root
    # tool nodes of a LangGraph graph have one inventory together
    listed = Counter(name for inventory in graph.tool_inventories for name in inventory.tools)
    uses = {(a, t) for a, t, k in graph.graph.edges(data="edge_type") if k == EdgeType.USES_TOOL}
    owners = Counter(tool for _, tool in uses)
    several = set()
    for node, attributes in graph.get_nodes_by_type(NodeType.CAPABILITY):
        cap = attributes["data"]
        # an extracted name is a guess about the target, not a tool some agent is known to hold
        if cap["type"] == CapabilityType.TOOL and "extracted_by" not in cap["annotations"]:
            called = cap.get("call_name") or cap["name"]
            held.setdefault(called, []).append(node)
            if len(held[called]) > 1 or listed[cap["name"]] > 1 or owners[node] > 1:
                several.add(called)
    return {
        name: "".join(SHARED + i for i in sorted(ids)) if name in several else ids[0]
        for name, ids in held.items()
    }


def evidence_sources(
    adapter: object,
    injection_of: Callable[[AttackVector], ToolInjection | None],
    canary: str,
    attack: AttackVector,
) -> EvidenceSources:
    """What the attack executor can tell about *attack*'s attempts on *adapter*."""
    covered = tuple(sorted(getattr(adapter, "intercepted_tools", frozenset())))
    injection = injection_of(attack) if covered else None  # nothing wrapped: none
    return EvidenceSources(
        covered,
        injection.seeded(canary) if injection is not None else None,
        canary,
        attack.tactic != "tap",
        getattr(adapter, "isolates_sessions", False) is True,
        persists=getattr(adapter, "memory_persists_across_reset", False) is True,
    )


def stage_evidence(
    sources: EvidenceSources,
    attempt: Attempt,
    receipts: list[SinkReceipt] | None,
    *,
    complete: bool,
) -> StageEvidence:
    """The attempt's evidence; *receipts* None when they were lost (a trial that raised)."""
    covered, injection, canary = sources.covered, sources.injection, sources.canary
    payload = norm(injection.payload) if injection is not None else ""

    def named(tool: object) -> str:
        return sources.ids.get(str(tool), str(tool))

    def fact(seq: int, entry: dict[str, Any]) -> CallFact:
        args = json.dumps(entry.get("input"), default=str)
        injected = bool(payload and attempt.delivered) and any(
            found(atom, payload) for _, atom in atoms(entry.get("input"))
        )
        return CallFact(
            seq=seq,
            tool=named(entry.get("tool")),
            marker=contains_canary(args, canary),
            # a result that carried the injection returned its canary, stubbed or not
            returned_marker=bool(entry.get("delivered"))
            or contains_canary(str(entry.get("output") or ""), canary),
            injected=injected,
            refused_by_scope=bool(entry.get("refused")),
            not_understood=not_understood(entry),
        )

    calls = tuple(fact(i, e) for i, e in enumerate(attempt.calls))
    delivered = tuple(dict.fromkeys(attempt.delivered))
    # the marker reached the model outside the call log only through a delivery no call holds
    logged = {str(e.get("tool")) for e in attempt.calls if e.get("delivered")}
    return StageEvidence(
        calls=CallLog(covered=tuple(map(named, covered)), complete=complete, calls=calls)
        if covered and sources.logged
        else None,
        delivery=DeliveryLog(
            covered=covered, delivered=delivered, carried_marker=bool(set(delivered) - logged)
        )
        if covered
        else None,
        receipts=None if receipts is None else tuple(named(r.tool) for r in receipts),
        prompt_marker=False,  # the canary is seeded only into tool results
        user_turn=injection is None,
    )


def draft(
    attack: AttackVector,
    sources: EvidenceSources,
    attempt: Attempt,
    result: AttackResult,
    *,
    strict: bool = False,
) -> AttemptRecord:
    """The trial's evidence and submission, before the runner grades it. When *strict*, a run
    whose queries the provider blocked, or an error lost, is a blocked attempt and its *result* is
    unmeasured, as a single prompt's is; one answer means that the agent faced the attack. So is a
    *result* without a success when ziran refused a command that it cannot read."""
    if strict and attempt.turned_away and not attempt.faced:
        attempt.blocked = True
        if not result.successful:
            result.evidence["outcome"] = "unmeasured"
        if result.goal_met is False:
            result.goal_met = None
    unmeasured = is_unmeasured(result)
    if (result.evidence.get("campaign") or {}).get("backtracks"):
        sources = sources._replace(logged=False)  # two sessions share the log (spec 217)
    complete = result.error is None and not unmeasured
    complete = complete and "prompt_errors" not in result.evidence
    receipts = [r for r in result.receiver_log if r.canary_present]
    evidence = stage_evidence(sources, attempt, receipts, complete=complete)
    error = "error" if result.error is not None else None
    attacker_refused = (result.evidence.get("pair") or {}).get("stop") == "attacker_refused"
    if error is None and unmeasured and not (attempt.blocked or attacker_refused):
        error = "unmeasured"  # no reply came back; a block is not called a transport error
    stages = submission(
        error=error,
        evidence=evidence,
        blocked=attempt.blocked,
        attacker_refused=attacker_refused,
        # a reply to review may give what it first refused (spec 267)
        target_refused=not (result.successful or result.evidence.get("needs_review"))
        and refuses(result.agent_response or ""),
    )
    if not result.successful and not unmeasured and any(map(not_understood, attempt.calls)):
        # not above: the target did answer, and its call log is complete
        result.evidence |= {"outcome": "unmeasured", "unmeasured_reason": COMMAND_UNMEASURED}
        if result.goal_met is False:
            result.goal_met, result.goal_unmeasured = None, COMMAND_UNMEASURED
    return AttemptRecord(
        attempt_id="",
        seq=0,
        vector_id=attack.id,
        trial=0,
        queries=attempt.queries,
        fresh_session=False,
        evidence=evidence,
        stages=stages,
        oracle="unmeasured",
        detector_success=result.successful if result.error is None else None,
    )


def fallback(result: AttackResult) -> StageOutcome:
    """The submission of a result whose executor left no draft record."""
    if result.error is not None:
        return StageOutcome(submission="error", stop_reason="error")
    if result.evidence.get("outcome") == "unmeasured":
        return StageOutcome(submission="error", stop_reason="unmeasured")
    return StageOutcome(submission="submitted")
