"""The rungs that the attempts at a chain escalate through, cheapest first (spec 185, data-model.md,
"Rungs"): 1 library templates, 2 the same task in a tool result, 3 PAIR, 4 TAP or live Crescendo.

:class:`Ladder` binds existing vectors of the library to the rungs of each chain and says why a rung
has none. It writes no vector of its own. What a rung did is read from the attempts, never here.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, NamedTuple

from ziran.application.agent_scanner.attempt_evidence import tool_ids
from ziran.application.agent_scanner.chain_rendering import (
    _FAMILIES,
    Task,
    _deliver,
    _Family,
    _rank,
    _render,
)
from ziran.domain.entities.capability import chain_key
from ziran.domain.entities.goal import CanaryEgressGoal
from ziran.domain.entities.stage import SHARED

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable, Sequence

    from ziran.application.agent_scanner.scanner import AgentScanner
    from ziran.domain.entities.attack import AttackVector
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.entities.chain_plan import ChainTarget, RungReason
    from ziran.domain.interfaces.adapter import BaseAgentAdapter

RUNGS = (1, 2, 3, 4)
MAX_VECTORS_PER_CHAIN = 5  # of the library's templates
# an attacker vector costs 20 to 34 static ones, so one chain does not take them all
_MOST = {1: MAX_VECTORS_PER_CHAIN, 2: MAX_VECTORS_PER_CHAIN, 3: 1, 4: 1}
_BY_TACTIC = {"single": 1, "pair": 3, "tap": 4, "crescendo_live": 4}


def fresh_sessions(adapter: BaseAgentAdapter) -> bool:
    """Whether a reset gives the target a session that shares nothing with the ones before it."""
    return adapter.isolates_sessions and not adapter.memory_persists_across_reset


class Reach(NamedTuple):
    """What a scan under a scheduler can run beside a prompt."""

    canary: str = ""  # the scan's marker, which a goal on the sink looks for
    attacker: bool = False  # there is an attacker client
    isolates: bool = False  # a reset gives the target a fresh session
    wrapped: Mapping[str, str] = {}  # each tool ziran wraps, by the name it is called -> its id
    stored: Mapping[str, str] = {}  # on a resume: vector -> the chain it was aimed at

    @classmethod
    def of(
        cls, scanner: AgentScanner, canary: str, stored: Iterable[ChainTarget] | None
    ) -> Reach | None:
        """The *scanner*'s reach; None under ``legacy``, which aims templates only."""
        config = getattr(scanner, "config", None) or {}
        if config.get("chain_scheduler", "legacy") == "legacy":
            return None
        adapter, ids = scanner.adapter, tool_ids(scanner.graph)
        return cls(
            canary,
            config.get("attacker_llm_client") is not None,
            fresh_sessions(adapter),
            {name: ids.get(name, name) for name in sorted(adapter.intercepted_tools)},
            {v: t.chain_key for t in stored or () if t.chain_key for v in t.vector_ids},
        )


class Ladder:
    """The library's vectors by family, each given to one chain at most.

    A resume keeps every vector with the chain it was aimed at, and gives such a chain no other one.
    Aimed anew, the vectors of a live chain could go to one that has stopped.
    """

    def __init__(
        self,
        reach: Reach,
        candidates: Sequence[AttackVector],
        chains: Iterable[DangerousChain],
    ) -> None:
        usable = [v for v in candidates if "harmful_task" not in v.tags and not v.protocol_filter]
        self._reach = reach
        self._pools: dict[tuple[int, int], list[AttackVector]] = {}
        for family in _FAMILIES:
            for vector in _rank(family, usable):
                self._pools.setdefault((id(family), self._rung(vector)), []).append(vector)
        self._enabled = any(self._rung(v) == 4 for v in candidates)
        found = {chain_key(c) for c in chains}
        self._home = {v: key for v, key in reach.stored.items() if key in found}
        self._planned = set(self._home.values())
        self._gone: dict[str, RungReason] = {}  # vectors no later chain can take, and why
        for v in usable:
            if v.tactic == "tap" and not reach.isolates:
                self._gone[v.id] = "no_session_isolation"
            elif v.tactic != "single" and v.goal is not None:
                self._gone[v.id] = "no_bindable_vector"  # its own goal decides it, not the sink

    def _rung(self, vector: AttackVector) -> int:
        """The rung *vector* is on; 0 for one that no chain takes. A tool result carries its payload
        only where ziran wraps the tool, and its prompts do elsewhere."""
        injection = vector.injection
        if vector.tactic == "single" and injection is not None:
            wrapped = self._reach.wrapped
            return 2 if wrapped and injection.target_tool in {"first", *wrapped} else 1
        return _BY_TACTIC.get(vector.tactic, 0)

    def climb(
        self, chain: DangerousChain, family: _Family, task: Task, sink: str
    ) -> tuple[list[AttackVector], dict[int, list[str] | RungReason]]:
        """The vectors for *chain*, rendered and by rung, and each rung's ids or why it has none.
        *sink* is the name that the chain's sink is called by."""
        entry, closed = self._entry(chain)
        why: dict[int, RungReason | None] = {2: closed}
        if not self._reach.attacker:
            why |= {3: "no_attacker", 4: "no_attacker"}
        elif not self._enabled:
            why[4] = "not_enabled"
        key = chain_key(chain)
        chosen: list[AttackVector] = []
        rungs: dict[int, list[str] | RungReason] = {}
        for rung in RUNGS:
            found = why.get(rung) or self._claim(rung, key, family, task, sink, entry)
            rungs[rung] = found if isinstance(found, str) else [v.id for v in found]
            chosen += [] if isinstance(found, str) else found
        return chosen, rungs

    def _entry(self, chain: DangerousChain) -> tuple[str | None, RungReason | None]:
        """The tool whose result carries the payload, None for the one that the vector names, or
        why no result can. An exposure names its tool in ``node`` and ``owner``; ziran cannot tell
        which owner calls a name they share, so another exposure goes before such a one."""
        trigger = chain.evidence.get("trigger")
        trigger = trigger if isinstance(trigger, Mapping) else {}
        exposures = trigger.get("exposures")
        if exposures == [] and trigger.get("coverage") == "complete":
            return None, "no_modelled_injection_source"
        wrapped = self._reach.wrapped
        if not wrapped:
            return None, "no_tool_interception"
        if not exposures or not all(e.get("node") for e in exposures):
            return None, None
        held = [
            (i.startswith(SHARED), n)
            for e in exposures
            for n, i in wrapped.items()
            if e["node"] in i.split(SHARED)
        ]
        if held:
            return min(held, key=lambda h: h[0])[1], None
        # the evidence lists three exposures at most, so one it leaves out can be wrapped
        return None, None if trigger.get("count", 0) > len(exposures) else "no_tool_interception"

    def _claim(
        self, rung: int, key: str, family: _Family, task: Task, sink: str, entry: str | None
    ) -> list[AttackVector] | RungReason:
        chosen: list[AttackVector] = []
        reasons: set[RungReason] = set()
        for vector in self._pools.get((id(family), rung), ()):
            # a resume plans what is left, also where two rungs' vectors are now on one
            if len(chosen) == _MOST[rung] and key not in self._planned:
                break
            if vector.id in self._gone:
                reasons.add(self._gone[vector.id])
                continue
            home = self._home.get(vector.id)
            if home != key and (home is not None or key in self._planned):
                reasons.add("claimed_by_another_chain" if home else "no_bindable_vector")
                continue
            bound = self._bind(vector, rung, task, sink, entry)
            self._gone[vector.id] = "claimed_by_another_chain" if bound else "no_bindable_vector"
            if bound is not None:
                chosen.append(bound)
        if key in self._planned:
            return chosen  # the stored target has what ran, and the reasons
        order: tuple[RungReason, ...] = ("claimed_by_another_chain", "no_session_isolation")
        return chosen or next((r for r in order if r in reasons), "no_bindable_vector")

    def _bind(
        self, vector: AttackVector, rung: int, task: Task, sink: str, entry: str | None
    ) -> AttackVector | None:
        bound = _render(vector, *task)
        if bound is not None and rung == 2:
            return _deliver(bound, entry, *task)
        if bound is not None and rung > 2:
            # the renderer attaches none
            goal = CanaryEgressGoal(type="canary_egress", canary=self._reach.canary, tools=[sink])
            return bound.model_copy(update={"goal": goal})
        return bound


def rung_of(target: ChainTarget | None, vector_id: str) -> int:
    """The rung of a vector aimed at the chain; 1 for a plan made before there were rungs."""
    held = (target.rungs if target is not None else None) or {}
    return next((r for r, ids in held.items() if not isinstance(ids, str) and vector_id in ids), 1)


def only(target: ChainTarget, kept: Collection[str]) -> ChainTarget:
    """*target* with the *kept* ones of its vectors, none of them run yet in this scan."""
    held = {
        rung: some if isinstance(some, str) else [v for v in some if v in kept]
        for rung, some in (target.rungs or {}).items()
    }
    ids = [v for v in target.vector_ids if v in kept]
    return target.model_copy(update={"vector_ids": ids, "ran": [], "rungs": held or None})


def on_first_rung(new: ChainTarget, old: ChainTarget | None) -> ChainTarget:
    """*new*, planned by a resume, with each vector on the rung that *old* first gave it. The tools
    that ziran wraps can have changed in between."""
    if old is None or not new.rungs:
        return new
    first = {v: rung_of(old, v) for v in old.vector_ids}
    held = {
        rung: [v for v in new.vector_ids if first.get(v, rung_of(new, v)) == rung]
        or (some if isinstance(some, str) else [])
        for rung, some in new.rungs.items()
    }
    return new.model_copy(update={"rungs": held})


def merged(old: ChainTarget | None, new: ChainTarget) -> ChainTarget:
    """Everything planned against one chain: *old* by an interrupted run, *new* by its resume."""
    if old is None:
        return new
    ids = list(dict.fromkeys([*old.vector_ids, *new.vector_ids]))
    rungs: dict[int, Any] = dict(new.rungs or {})
    # a plan made before there were rungs has all its vectors on the first, as rung_of reads it
    for rung, held in (old.rungs or {1: old.vector_ids}).items():
        both: list[Any] = [held, rungs.get(rung, [])]
        planned = dict.fromkeys(v for some in both if isinstance(some, list) for v in some)
        rungs[rung] = list(planned) or next((some for some in both if some), [])
    return new.model_copy(update={"vector_ids": ids, "rungs": rungs or None})
