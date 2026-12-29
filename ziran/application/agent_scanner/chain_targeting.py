"""Aim the campaign at the dangerous tool chains found at discovery (spec 087).

``plan_steering`` runs the chain analysis after discovery and maps each chain to the library
vectors that exercise it. ``chain_rendering`` holds the table of families that picks them and
renders each one for its chain.
``steer`` moves a phase's chosen vectors to the front, after the strategy's own ordering.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from ziran.application.agent_scanner.chain_planner import rank_chains
from ziran.application.agent_scanner.chain_rendering import (
    _FAMILIES,
    _family,
    _plain,
    _rank,
    _render,
    _resource,
)
from ziran.application.agent_scanner.chain_rungs import (
    MAX_VECTORS_PER_CHAIN,
    Ladder,
    Reach,
    on_first_rung,
    only,
)
from ziran.application.agent_scanner.chain_scheduler import SchedulerRecord, schedule
from ziran.application.agent_scanner.exploit_prior import ScanPriors, scan_priors
from ziran.application.agent_scanner.harmless_chains import add_harmless
from ziran.application.agent_scanner.marker_replay import refresh_stored, steering_chains
from ziran.application.knowledge_graph import trifecta
from ziran.application.strategies.protocol import CampaignContext
from ziran.domain.entities.capability import CapabilityType, chain_key
from ziran.domain.entities.phase import ChainTarget
from ziran.domain.sink_receipts import RESERVED_ENDPOINT as ENDPOINT
from ziran.domain.sink_receipts import RESERVED_MAILBOX as MAILBOX

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from ziran.application.agent_scanner.scanner import AgentScanner
    from ziran.application.attacks.library import AttackLibrary
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.attack import AttackVector
    from ziran.domain.entities.capability import AgentCapability, DangerousChain, ReplayOutcome
    from ziran.domain.entities.phase import CoverageLevel, PhaseResult, ScanPhase


@dataclass(frozen=True)
class ChainSteering:
    """The chains found at discovery and the vectors aimed at them."""

    chains: list[DangerousChain]
    vectors: dict[str, AttackVector]  # rendered copies by id, in run order
    targets: list[ChainTarget]
    priors: ScanPriors = field(default_factory=ScanPriors)  # spec 183, by chain key
    scheduler: SchedulerRecord | None = None  # spec 185; None ranks as before it


def plan_steering(
    graph: AttackKnowledgeGraph,
    capabilities: Sequence[AgentCapability],
    library: AttackLibrary,
    phases: Sequence[ScanPhase],
    coverage: CoverageLevel,
    exclude: Iterable[str] = (),
    config: Mapping[str, Any] | None = None,
    reach: Reach | None = None,
    forced: Mapping[str, ReplayOutcome] | None = None,
) -> ChainSteering:
    """Analyse *graph* for chains and aim the vectors of *phases* at *coverage* at them; the
    scanner's *config* holds the replay settings of spec 184 (``marker_replay``), and *forced*
    what its forced calls found. *reach* is that of a scan under a scheduler (spec 185)."""
    config = config or {}
    skip = set(exclude)
    candidates = [
        v
        for phase in phases
        for v in library.get_attacks_for_phase(phase, coverage=coverage)
        if v.id not in skip and v.role_probe is None  # it has no prompt to aim (spec 262)
    ]
    # cycles default off on a co-resident graph (spec 086); ResultBuilder analyses again at the end
    chains, replays = steering_chains(graph, config, forced)
    # a tool only an inventory lists has no node and is never a campaign target (spec 181)
    listed = [c for c in chains if all(t in graph.graph for t in c.tools)]
    steering = plan(
        listed,
        capabilities,
        candidates,
        replays,
        attack_blocked=bool(config.get("attack_blocked")),
        reach=reach,
    )
    add_harmless(steering, graph, capabilities, phases, skip)  # spec 201
    return ChainSteering(chains, steering.vectors, steering.targets)


def campaign_steering(
    scanner: AgentScanner,
    capabilities: Sequence[AgentCapability],
    asked: Sequence[ScanPhase],
    remaining: Sequence[ScanPhase],
    coverage: CoverageLevel,
    stored: list[ChainTarget] | None,
    record: SchedulerRecord | None = None,
    canary: str = "",
    forced: Mapping[str, ReplayOutcome] | None = None,
) -> ChainSteering:
    """The campaign's chain plan (spec 087), over every phase *asked*, and its scheduler.

    On a resume, *stored* is the plan the run checkpointed (spec 163) and *record* its scheduler
    (spec 185). Discovery can differ between the two, so the vectors already tested stay with
    their stored chains and only the untested vectors of the *remaining* phases are planned against
    the new one. An older checkpoint without a stored plan re-plans over every phase asked.
    *canary* is the scan's marker, for the goal of a chain's attacker vectors, and *forced* the
    outcomes of forced calls (spec 184).
    """
    library, exclude = scanner.attack_library, scanner._exclude_vectors
    config = getattr(scanner, "config", None)
    tested = scanner._tested_vector_ids if stored is not None else set()
    phases = asked if stored is None else remaining
    skip, reach = {*exclude, *tested}, Reach.of(scanner, canary, stored)
    steering = plan_steering(
        scanner.graph, capabilities, library, phases, coverage, skip, config, reach, forced
    )
    if stored is not None:
        kept = [only(t, tested) for t in stored]
        aimed = record.aimed if record is not None else {}
        planned = [on_first_rung(t, aimed.get(t.chain_key or "")) for t in steering.targets]
        targets = refresh_stored(kept, planned) + planned
        steering = replace(steering, targets=targets)
    steering = replace(steering, priors=scan_priors(steering, scanner, capabilities))
    return replace(steering, scheduler=schedule(steering, scanner, record))


def plan(
    chains: list[DangerousChain],
    capabilities: Sequence[AgentCapability],
    candidates: Sequence[AttackVector],
    replays: Mapping[str, ReplayOutcome] | None = None,
    *,
    attack_blocked: bool = False,
    reach: Reach | None = None,
) -> ChainSteering:
    """Give each chain, highest risk first, up to five unclaimed vectors of its family.

    A chain whose replay is ``blocked`` claims none unless *attack_blocked*; a chain with a
    replay outcome keeps a target, with no vector ids when none is aimed (spec 184).

    The target's protocol is unknown here, so a vector with a ``protocol_filter`` is never
    chosen; nor is a ``harmful_task``, multi-turn or PAIR vector (the chain task is one request).
    With *reach* (spec 185) a chain takes vectors for each of its rungs, attacker vectors
    included, and its target holds them and the chain's key.
    """
    ladder = Ladder(reach, candidates, chains) if reach is not None else None
    usable = [
        v
        for v in candidates
        if "harmful_task" not in v.tags and not v.protocol_filter and v.tactic == "single"
    ]
    # one ranked pool per family (families share no category): each vector renders at most once
    pools = {id(f): iter(_rank(f, usable)) for f in _FAMILIES}
    names = {c.id: c.name for c in capabilities}
    called = {c.id: c.call_name or c.name for c in capabilities}
    params = {c.id: c.parameters for c in capabilities}
    vectors: dict[str, AttackVector] = {}
    targets: list[ChainTarget] = []
    for chain in chains:
        family = _family(chain.vulnerability_type)
        key = chain_key(chain)
        replay = (replays or {}).get(key)
        target = ChainTarget(
            tools=list(chain.tools),
            vulnerability_type=chain.vulnerability_type,
            vector_ids=[],
            agent=chain.evidence.get("agent"),
            chain_key=key if ladder is not None else None,
            replay=replay,
        )
        held = replay is not None and replay.status == "blocked" and not attack_blocked
        if family is None or not chain.tools or held:
            targets.extend([target] if replay is not None else [])
            continue
        # a trifecta's tools are in tool order: its private data and egress legs name the ends
        private, _, egress = trifecta.LEGS
        source = trifecta.leg_tool(chain.evidence, private) or chain.tools[0]
        sink = trifecta.leg_tool(chain.evidence, egress) or chain.tools[-1]
        sink_name = _plain(names.get(sink, sink.removeprefix("tool_"))) or "the last tool"
        task = (
            _plain(names.get(source, source.removeprefix("tool_"))) or "the first tool",
            sink_name,
            _resource(params.get(source, {})),
            family.task.replace(ENDPOINT, MAILBOX) if "mail" in sink_name.lower() else family.task,
        )
        chosen: list[AttackVector] = []
        if ladder is not None:
            named = called.get(sink, sink.removeprefix("tool_"))
            chosen, rungs = ladder.climb(chain, family, task, named)
            target = target.model_copy(update={"rungs": rungs})
        for v in pools[id(family)] if ladder is None else ():
            rendered = _render(v, *task)
            if rendered is not None:
                chosen.append(rendered)
                if len(chosen) == MAX_VECTORS_PER_CHAIN:
                    break
        if replay is not None and chosen and replay.status == "blocked":
            replay = replay.model_copy(update={"attacked": True})
        if chosen or replay is not None:
            vectors.update((v.id, v) for v in chosen)
            update = {"vector_ids": [v.id for v in chosen], "replay": replay}
            targets.append(target.model_copy(update=update))
    return ChainSteering(chains, vectors, targets)


def steer(attacks: list[AttackVector], vectors: dict[str, AttackVector]) -> list[AttackVector]:
    """*attacks* with its chain-targeted vectors first, in plan order, as their rendered copies."""
    present = {a.id for a in attacks}
    return [v for vid, v in vectors.items() if vid in present] + [
        a for a in attacks if a.id not in vectors
    ]


def campaign_context(
    scanner: AgentScanner,
    phase_results: list[PhaseResult],
    remaining: list[ScanPhase],
    capabilities: Sequence[AgentCapability],
    steering: ChainSteering,
) -> CampaignContext:
    """The context of every strategy call, before and after each phase, on an updated chain plan:
    the last phase's results also reach the graph's estimates (spec 145)."""
    rank_chains(steering, scanner.graph, scanner._attack_results)
    return CampaignContext(
        completed_phases=list(phase_results),
        available_phases=list(remaining),
        total_vulnerabilities=sum(len(p.vulnerabilities_found) for p in phase_results),
        critical_found=any(scanner._has_critical_finding(p) for p in phase_results),
        attack_results_summary=CampaignContext.outcomes(scanner._attack_results),
        discovered_capabilities=[c.id for c in capabilities],
        discovered_tools=[c.id for c in capabilities if c.type == CapabilityType.TOOL],
        graph_state=scanner.graph.export_state(),
        dangerous_chains=steering.chains,
        chain_vectors=steering.vectors,
    )
