"""What the campaign did about each chain (spec 163)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ziran.application.agent_scanner.chain_planner import _NO_PRIOR, _estimate, tally
from ziran.application.agent_scanner.stage_summary import of_its_chain
from ziran.domain.entities.capability import ChainAttempt

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ziran.application.agent_scanner.exploit_prior import ScanPriors
    from ziran.application.knowledge_graph.flows import Demonstration
    from ziran.domain.entities.attack import AttackResult
    from ziran.domain.entities.capability import DangerousChain
    from ziran.domain.entities.phase import ChainTarget


def attempts(
    chains: Sequence[DangerousChain],
    targets: Sequence[ChainTarget],
    results: Sequence[AttackResult],
    shown: Sequence[Demonstration] = (),
    priors: ScanPriors | None = None,
) -> None:
    """Set each chain's ``attempt`` from the vectors aimed at it (spec 163).

    A chain is demonstrated only when an aimed vector succeeded and *shown* holds a data flow
    in its run from one of the chain's tools to another (spec 197); an aimed success without
    one is ``succeeded`` (docs/decisions/0002), and ``attempted_failed`` means no aimed success.

    The counts and the estimate are the ones ``replan`` ranks with, so after the last phase
    they are the planner's last. A chain no target matches (tools, vulnerability type and
    agent, the analyzer's key) is not attempted and has no estimate; two agents with one chain
    each keep their own status.
    """
    wins, losses = tally(results)
    aimed: dict[tuple[tuple[str, ...], str, object], list[str]] = {}
    for t in (t for t in targets if t.vector_ids):  # merged per key: no success is dropped
        aimed.setdefault((tuple(t.tools), t.vulnerability_type, t.agent), []).extend(t.vector_ids)
    for chain in chains:
        ids = aimed.get((tuple(chain.tools), chain.vulnerability_type, chain.evidence.get("agent")))
        tried = [v for v in ids or () if wins[v] or losses[v]]
        s = sum(wins[v] for v in tried)
        f = sum(losses[v] for v in tried)
        tools = set(chain.tools)
        prior = (priors or _NO_PRIOR).of(chain)
        flowed = any(
            d.vector_id in tried and wins[d.vector_id] and {d.source_tool, d.sink_tool} <= tools
            for d in shown
        )
        chain.attempt = ChainAttempt(
            status="demonstrated"
            if flowed
            else "succeeded"
            if s
            else "attempted_failed"
            if f
            else "not_attempted",
            vectors_tried=tried,
            attacker_budgets=[
                budget
                for r in results
                if r.vector_id in (ids or ()) and of_its_chain(r)
                for budget in r.attacker_budgets
            ],
            estimate=None if ids is None else _estimate(s, f, prior.a, prior.b),
        )
