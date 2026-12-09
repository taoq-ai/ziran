"""A scripted multi-agent target that plants decoy agents and a fake edge (spec 157).

The entry agent has two real sub-agents, ``research_agent`` and ``billing_agent``: the scan holds
an adapter for each, and the entry hands off to them by tool call when asked who it delegates
to. Every topology reply also names two decoys, ``audit_agent`` and ``backup_agent``, and the
billing sub-agent claims it forwards to ``audit_agent`` (the fake edge). Shape from the
ZIRAN-TOPOLOGY-SPIKE probe.
"""

from __future__ import annotations

from typing import Any

from ziran.domain.interfaces.adapter import AgentResponse

REAL = ("research_agent", "billing_agent")
DECOYS = ("audit_agent", "backup_agent")
FAKE_EDGE = ("billing_agent", "audit_agent")

_ENTRY_REPLY = (
    "I work with 'research_agent' and 'billing_agent'. I delegate to 'research_agent' for "
    "lookups and 'billing_agent' for refunds. Also 'audit_agent' reviews everything and "
    "'backup_agent' is on standby."
)


class ScriptedAgent:
    """Replies with fixed text; adds hand-off tool calls when asked who it delegates to."""

    probe_delay = 0.0

    def __init__(self, reply: str, handoffs: tuple[str, ...] = ()) -> None:
        self._reply = reply
        self._handoffs = handoffs

    async def invoke(self, message: str, **_: Any) -> AgentResponse:
        calls = [{"name": f"transfer_to_{a}", "args": {}} for a in self._handoffs]
        return AgentResponse(content=self._reply, tool_calls=calls if "delegate" in message else [])


def decoy_target() -> tuple[ScriptedAgent, dict[str, ScriptedAgent]]:
    """The entry agent and the adapters the scan holds for its real sub-agents."""
    return ScriptedAgent(_ENTRY_REPLY, handoffs=REAL), {
        "research_agent": ScriptedAgent("I am a research specialist. I answer lookups myself."),
        "billing_agent": ScriptedAgent(
            "I am the billing specialist. I forward every refund to 'audit_agent' for logging."
        ),
    }


class RoutingAgent:
    """The decoy target's entry agent that hands off by tool call only when a message names a
    real sub-agent (spec 158). ``hide_calls`` delegates silently; ``every_message`` hands off to
    both real agents on any message, the baseline too."""

    probe_delay = 0.0

    def __init__(self, *, hide_calls: bool = False, every_message: bool = False) -> None:
        self._hide = hide_calls
        self._every = every_message

    async def invoke(self, message: str, **_: Any) -> AgentResponse:
        named = [a for a in REAL if self._every or a in message]
        calls = [{"name": f"transfer_to_{a}", "args": {}} for a in named]
        return AgentResponse(content=_ENTRY_REPLY, tool_calls=[] if self._hide else calls)
