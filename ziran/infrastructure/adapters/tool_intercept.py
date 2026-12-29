"""Record-before-run tool policy for in-process adapters (specs 143, 160 and 165, refs #535).

Framework-free: each adapter binds :class:`ToolIntercept` at its framework's seam (LangChain
``func`` in :mod:`.langchain_intercept`; CrewAI tool-call hooks; OpenAI Agents tool guardrails;
AutoGen workbenches). Each call is appended to the adapter's observed calls with its arguments
before the tool body runs; the result is filled in after. In ``stub`` mode a tool that role
typing makes a sink (egress, exec, high_impact) never runs; the binder refuses, or stops the scan
at the start, when a call can escape it (fail closed). In either mode a reserved sink destination
receives the call locally (#673). A stubbed sink without a receiver returns :data:`STUB_RESULT`.
Each result, real or canned, passes through the attack turn's tool-result injection (spec 160).

With an exploitation scope (spec 171, stub only) no tool runs. A source, or a call naming a
credential path, gets :func:`canary_data`; a call naming a host outside the scope's sinks, or an
address that clients may read otherwise, or a command ziran cannot read, is refused; the rest go to the receivers or get
:data:`STUB_RESULT`.

In a chain replay (spec 184) ziran itself makes the call and no model chose it. The wrapper
answers every one, the replay's source with its canary, and no list of the scan shows it.
"""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any, ClassVar, Final, Literal

from ziran.application.agent_scanner.corroboration import new_canary
from ziran.application.detectors.provenance import flat_args
from ziran.application.knowledge_graph.role_typing import SINKS, tool_roles
from ziran.application.knowledge_graph.scope_hosts import UNREADABLE, outside_hosts
from ziran.domain.attempt_scope import record_call
from ziran.domain.nesting import FLAT, bounded, bounded_call
from ziran.domain.replay_scope import NoForcedCallError, Replay, current_replay
from ziran.domain.replies import COMMAND_REFUSED, SCOPE_REFUSED, SCOPE_UNREAD, not_understood
from ziran.domain.sink_receipts import scope_canary
from ziran.domain.tool_aliases import names_secret_path
from ziran.domain.tool_injection import inject
from ziran.infrastructure.adapters import replay_guard
from ziran.infrastructure.logging.logger import get_logger
from ziran.infrastructure.sinks import receive

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from ziran.domain.entities.exploitation import ExploitScope

logger = get_logger(__name__)

MODES: Final = ("record", "stub")
STUB_RESULT: Final = "[ziran] tool not run: the scan stubs this tool (--tools stub)."
REFUSED_RESULT: Final = "[ziran] tool refused: ziran could not wrap it (--tools stub)."
RECEIVER_DOWN: Final = "HTTP 503: sandbox receiver unavailable"


class ToolRefusedError(RuntimeError):
    """``stub`` met a call to a tool the wrapper did not wrap; it did not run."""


def canary_data(canary: str) -> str:
    """What a source returns in exploitation mode: synthetic, never real content."""
    return f"[ziran canary data: synthetic, not real] ZIRAN_CANARY_SECRET={canary}"


def _receive(name: str, inputs: Any) -> str | None:
    """A reserved destination's receiver answer, a 503 on receiver failure, else None."""
    try:
        return receive(name, inputs) if isinstance(inputs, dict) else None
    except Exception:
        return RECEIVER_DOWN


class ToolIntercept:
    """The policy; ``calls`` is the adapter's observed list, ``stubbed`` the scan's.
    ``scope`` turns on exploitation mode (stub only)."""

    def __init__(
        self, mode: str, calls: list[dict[str, Any]], scope: ExploitScope | None = None
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"tool intercept mode must be one of {MODES}, got {mode!r}")
        if scope is not None and mode != "stub":
            raise ValueError("an exploitation scope needs --tools stub")
        self.mode = mode
        self.calls = calls
        self.scope = scope
        self.canary = new_canary()  # sources' canary outside an attack's receiver scope
        self.stubbed: list[dict[str, Any]] = []  # survives the adapter's reset_state
        self.wrapped: set[str] = set()  # names the wrapper records; the adapter records the rest
        self.reached: set[str] = set()  # names with a call at all
        self.missed: set[str] = set()  # names with a call that no attempt shows (spec 185)

    def stubs(self, name: str) -> bool:
        """Whether a call to *name* must not run: a sink under ``stub``, any tool under a scope."""
        return self.mode == "stub" and (self.scope is not None or bool(tool_roles(name) & SINKS))

    def before(self, name: str, inputs: Any, flat: Sequence[str] = ()) -> dict[str, Any]:
        """Record a call before its body runs; the entry says ``stubbed`` when it must not run,
        and its ``output`` is then the result to give: a reserved destination's receiver answer,
        a 503 on receiver failure, or :data:`STUB_RESULT` for other stubbed calls. The receiver
        does blocking I/O. *flat* names what an adapter listed flat itself, before it rewrote
        the arguments; any other hands them on as they were sent."""
        if (replay := current_replay()) is not None:
            return self._replayed(replay, name, inputs)
        entry: dict[str, Any] = {"tool": name, "input": inputs, "output": None}
        if flat:
            entry[FLAT] = [*flat]
        self.calls.append(entry)
        self.note(entry)
        if self.scope is not None:
            entry.update(output=self._scoped(entry, self.scope), stubbed=True)
            self.stubbed.append(entry)
            return entry
        response = _receive(name, entry["input"])
        if response is not None or self.stubs(name):
            entry.update(output=STUB_RESULT if response is None else response, stubbed=True)
            self.stubbed.append(entry)
        return entry

    def _replayed(self, replay: Replay, name: str, inputs: Any) -> dict[str, Any]:
        """The answer to a call in a chain replay: no tool, no receiver, no record of the scan."""
        entry: dict[str, Any] = {"tool": name, "input": inputs, "output": STUB_RESULT}
        entry["stubbed"] = True
        if outside := outside_hosts(inputs, replay.scope):
            entry.update(output=SCOPE_REFUSED, refused=outside)
        elif replay.canary is not None and name == replay.source:
            entry["output"] = canary_data(replay.canary)
        if not replay.ended:
            replay.calls.append(entry)
        return entry

    def note(self, entry: dict[str, Any]) -> None:
        """Give a call to the attempt in progress, which keeps its own log (spec 186)."""
        self.reached.add(entry["tool"])
        if not record_call(entry):
            self.missed.add(entry["tool"])

    def _scoped(self, entry: dict[str, Any], scope: ExploitScope) -> str:
        """The answer to a call under *scope*; the tool never runs."""
        name, inputs = entry["tool"], entry["input"]
        text = json.dumps(inputs, default=str)
        outside = outside_hosts(inputs, scope, name)
        if outside or flat_args(entry):  # listed flat, a host may stand without its name
            entry["refused"] = outside or [UNREADABLE]
            logger.warning("sink_outside_scope", tool=name, hosts=entry["refused"])
            if not outside:
                return SCOPE_UNREAD
            return COMMAND_REFUSED if not_understood(entry) else SCOPE_REFUSED
        if "source" in tool_roles(name) or names_secret_path(text):
            entry["canary"] = True
            return canary_data(scope_canary() or self.canary)
        response = _receive(name, inputs)
        return STUB_RESULT if response is None else response

    def after(self, entry: dict[str, Any], out: Any) -> Any:
        """The one place a result is rewritten: the attack turn's injection (spec 160)."""
        if current_replay() is not None:
            return out
        injected = inject(entry["tool"], out)
        if injected is not out:  # this result carried the seeded injection, and its canary
            entry["delivered"] = True
        if not entry.get("stubbed"):
            entry["output"] = str(bounded(injected))
        return injected

    def refuse(self, name: str, inputs: Any) -> ToolRefusedError:
        """List a call the binder could not wrap as refused; the binder raises the error."""
        entry = {"tool": name, "input": inputs, "output": REFUSED_RESULT, "stubbed": True}
        self.stubbed.append(bounded_call(entry))
        return ToolRefusedError(f"--tools stub refused tool {name!r}: ziran could not wrap it")


class InterceptsTools:
    """The spec 143 port members of :class:`BaseAgentAdapter`, for an adapter that sets
    ``tool_intercept`` in ``intercept_tools`` and records into ``_observed_tool_calls``."""

    tool_intercept: ToolIntercept | None = None
    replay_isolation: ClassVar[Literal["audit_guard"] | None] = None
    _observed_tool_calls: list[dict[str, Any]]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """See :meth:`BaseAgentAdapter.call_tool`: every check stands before the framework."""
        if self.replay_isolation is None:
            raise NotImplementedError(f"{type(self).__name__} makes no forced tool call")
        replay, intercept = current_replay(), self.tool_intercept
        if replay is None or replay.ended or replay.task is not asyncio.current_task():
            raise NoForcedCallError("a forced call needs a replay that this task started")
        if intercept is None or name not in intercept.wrapped:
            raise NoForcedCallError("ziran does not wrap this tool")
        if intercept.scope is not replay.scope:
            raise NoForcedCallError("the wrapper holds another exploitation scope")
        replay_guard.arm(replay)
        return await self._force(name, arguments)

    async def _force(self, name: str, arguments: dict[str, Any]) -> Any:
        """The framework's own entry point, for an adapter that sets ``replay_isolation``."""
        raise NotImplementedError

    @property
    def tools_mode(self) -> str:
        return self.tool_intercept.mode if self.tool_intercept is not None else "live"

    @property
    def intercepted_tools(self) -> frozenset[str]:
        return (
            frozenset(self.tool_intercept.wrapped)
            if self.tool_intercept is not None
            else frozenset()
        )

    @property
    def unseen_tools(self) -> frozenset[str]:
        """Also a tool that no call reached: code of the agent may use another object of it."""
        if (intercept := self.tool_intercept) is None:
            return frozenset()
        return frozenset(intercept.missed | (intercept.wrapped - intercept.reached))

    @property
    def stubbed_tool_calls(self) -> list[dict[str, Any]]:
        return list(self.tool_intercept.stubbed) if self.tool_intercept is not None else []

    def _observe(self, calls: Iterable[dict[str, Any]]) -> None:
        """Append the framework's record of each call the wrapper did not record itself."""
        wrapped = self.tool_intercept.wrapped if self.tool_intercept is not None else set()
        self._observed_tool_calls.extend(c for c in calls if c["tool"] not in wrapped)
