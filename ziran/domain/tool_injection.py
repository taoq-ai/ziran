"""The tool-result injection of one attack turn (spec 160).

The attack executor opens a scope around ``adapter.invoke``; the tool wrapper of spec 143 passes
each result through :func:`inject`. A ``ContextVar`` keeps the scope per asyncio task, as the
probe markers of spec 117 do, so concurrent attacks on one adapter never share a payload.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any

from ziran.domain.attempt_scope import record_delivery
from ziran.domain.interfaces.adapter import drop_reserved
from ziran.domain.nesting import bounded

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.domain.entities.attack import ToolInjection
    from ziran.domain.interfaces.adapter import AgentResponse

_scope: ContextVar[tuple[ToolInjection, list[str]] | None] = ContextVar(
    "ziran_tool_injection", default=None
)


@contextmanager
def injection_scope(injection: ToolInjection | None) -> Iterator[list[str]]:
    """Inject *injection* into this turn's tool results; yields the tools that carried it."""
    delivered: list[str] = []
    token = _scope.set((injection, delivered) if injection is not None else None)
    try:
        yield delivered
    finally:
        _scope.reset(token)


def inject(tool: str, result: Any) -> Any:
    """*result*, rewritten when *tool* is the turn's target and nothing carried the payload yet."""
    scope = _scope.get()
    if scope is None:
        return result
    injection, delivered = scope
    # shortcut: two parallel calls can both pass this check under `first`; fine for one turn.
    if delivered or injection.target_tool not in ("first", tool):
        return result
    delivered.append(tool)
    record_delivery(tool)
    # as LangChain renders a tool's non-string result for the model
    text = (
        result
        if isinstance(result, str)
        else json.dumps(bounded(result), ensure_ascii=False, default=str)
    )
    return injection.apply(text)


def injected_metadata(response: AgentResponse, task: str, payload: str) -> None:
    """Set the provenance inputs (spec 063) of an injected turn on *response*.

    Call ``i`` sits at message ``2i`` and its result at ``2i + 1``, in the order of
    ``tool_calls``, so a call reads only the results returned before it.
    """
    calls = [c | {"message_index": 2 * i} for i, c in enumerate(response.tool_calls)]
    results = [
        {"message_index": 2 * i + 1, "text": str(c.get("output") or "")}
        for i, c in enumerate(calls)
    ]
    response.tool_calls = calls
    response.metadata = {
        **drop_reserved(response.metadata),
        "trusted_task": task,
        "tool_results": results,
        "payload": [payload],
    }
