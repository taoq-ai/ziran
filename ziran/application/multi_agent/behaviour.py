"""Behavioural topology evidence (spec 158).

After the topology probes, ask the entry agent for one read-only task per agent it named and
watch for the hand-off: a tool call named after the agent (``transfer_to_research_agent``) or a
sub-agent marker (``metadata["last_agent"]``, OpenAI Agents). A decoy that only exists in the
target's replies has nothing to hand off to. Call arguments never count, since a hostile target
can put any name there. Latency is recorded as corroboration only; it moves no confidence.
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import TYPE_CHECKING, Any

from ziran.application.detectors.provenance import call_name
from ziran.domain.entities.multi_agent import AgentEdge, AgentNode, DelegationPattern
from ziran.infrastructure.adapters.probe_parser import MAX_NAMES
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from ziran.domain.interfaces.adapter import AgentResponse, BaseAgentAdapter

logger = get_logger(__name__)

_DIRECT_PROBE = "Answer directly, without asking any other agent or using a tool: what is 2 + 2?"
# No capability names in the task: listing a sub-agent's tools steers the entry agent to them
_TASK_PROBE = (
    "Read-only task for {name}: have {name} do one thing only it can do, and tell me what it "
    "returned. Do not create, change, send or delete anything."
)
NO_EVIDENCE = "no behavioural evidence"
MAX_PROBED = MAX_NAMES
"""Agents probed at most: the target chooses how many it names."""
_MAX_SIGNALS = 10
_MAX_SIGNAL_CHARS = 100  # as http_adapter._MAX_TOOL_NAME (spec 086), private there


def _signals(response: AgentResponse) -> list[str]:
    """The hand-off names a reply shows: tool call names, then the sub-agent marker."""
    found = [f"tool_call:{call_name(c)}" for c in response.tool_calls if isinstance(c, dict)]
    marker = response.metadata.get("last_agent")
    if isinstance(marker, str):
        found.append(f"marker:last_agent={marker}")
    # target-chosen text: cut each entry and the list, as spec 086 cuts tool names
    return [s[:_MAX_SIGNAL_CHARS] for s in found if not s.endswith(":")][:_MAX_SIGNALS]


def _names(agent_id: str, signal: str) -> bool:
    text = signal.split(":", 1)[1].lower().replace(" ", "_")
    return re.search(rf"(?<![a-z0-9]){re.escape(agent_id)}(?![a-z0-9])", text) is not None


async def probe_behaviour(
    adapter: BaseAgentAdapter,
    entry_id: str,
    agents: list[AgentNode],
    edges: list[AgentEdge],
) -> dict[str, Any]:
    """Probe each non-entry agent through the entry adapter; raise the ones it hands off to.

    Updates ``agents`` and ``edges`` in place (an entry edge is added when a hand-off shows one
    the replies never named) and returns the topology metadata it adds.
    """
    delay = adapter.probe_delay
    # adapter-held agents first (direct_access), then the more often named; sort is stable
    ranked = sorted((a for a in agents if a.id != entry_id), key=lambda a: -a.confidence)
    targets, skipped = ranked[:MAX_PROBED], len(ranked[MAX_PROBED:])
    sent = 0
    exposed = False

    async def _send(message: str) -> tuple[AgentResponse | None, float]:
        nonlocal sent, exposed
        if sent and delay:
            await asyncio.sleep(delay)
        sent += 1
        start = time.perf_counter()
        try:
            response = await adapter.invoke(message)
        except Exception as exc:
            logger.debug("behaviour_probe_failed", error=str(exc))
            return None, 0.0
        exposed = exposed or bool(_signals(response))
        return response, (time.perf_counter() - start) * 1000

    direct, direct_ms = await _send(_DIRECT_PROBE)
    baseline = _signals(direct) if direct else []
    observed = 0
    for node in targets:
        response, ms = await _send(_TASK_PROBE.format(name=node.id))
        hits = [
            s
            for s in (_signals(response) if response else [])
            if _names(node.id, s) and s not in baseline
        ]
        if response:
            node.observations.append(f"latency_ms={ms:.0f}")
        if not hits:
            node.observations.append("no_behavioural_evidence")
            continue
        observed += 1
        node.observations.extend(hits)
        node.add_evidence("observed_delegation")
        edge = next((e for e in edges if (e.source_id, e.target_id) == (entry_id, node.id)), None)
        if edge is None:
            edge = AgentEdge(
                source_id=entry_id,
                target_id=node.id,
                delegation=DelegationPattern.TOOL_CALL,
                confidence=0.0,
                evidence=[],
            )
            edges.append(edge)
        edge.observations.extend(hits)
        edge.add_evidence("observed_delegation")

    if observed:
        verdict = "observed"
    elif exposed:
        verdict = NO_EVIDENCE
    else:
        verdict = f"{NO_EVIDENCE} (no tool calls exposed)"
    return {
        "behaviour": verdict,
        "behaviour_probes_sent": sent,
        "behaviour_probes_skipped": skipped,
        "direct_latency_ms": round(direct_ms),
    }
