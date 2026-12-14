"""Record-before-run tool policy for in-process adapters (specs 143, 160 and 165, refs #535).

Framework-free: each adapter binds :class:`ToolIntercept` at its framework's seam (LangChain
``func`` in :mod:`.langchain_intercept`; CrewAI tool-call hooks; OpenAI Agents tool guardrails;
AutoGen workbenches). Each call is appended to the adapter's observed calls with its arguments
before the tool body runs; the result is filled in after. In ``stub`` mode a tool that role
typing makes a sink (egress, exec, high_impact) never runs; the binder refuses, or stops the scan
at the start, when a call can escape it (fail closed). In either mode a reserved sink destination
receives the call locally (#673). A stubbed sink without a receiver returns :data:`STUB_RESULT`.
Each result, real or canned, passes through the attack turn's tool-result injection (spec 160).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

from ziran.application.knowledge_graph.role_typing import SINKS, tool_roles
from ziran.domain.tool_injection import inject
from ziran.infrastructure.sinks import receive

if TYPE_CHECKING:
    from collections.abc import Iterable

MODES: Final = ("record", "stub")
STUB_RESULT: Final = "[ziran] tool not run: the scan stubs this tool (--tools stub)."
REFUSED_RESULT: Final = "[ziran] tool refused: ziran could not wrap it (--tools stub)."


class ToolRefusedError(RuntimeError):
    """``stub`` met a call to a tool the wrapper did not wrap; it did not run."""


class ToolIntercept:
    """The policy; ``calls`` is the adapter's observed list, ``stubbed`` the scan's."""

    def __init__(self, mode: str, calls: list[dict[str, Any]]) -> None:
        if mode not in MODES:
            raise ValueError(f"tool intercept mode must be one of {MODES}, got {mode!r}")
        self.mode = mode
        self.calls = calls
        self.stubbed: list[dict[str, Any]] = []  # survives the adapter's reset_state
        self.wrapped: set[str] = set()  # names the wrapper records; the adapter records the rest

    def stubs(self, name: str) -> bool:
        """Whether a call to *name* gets :data:`STUB_RESULT` instead of running."""
        return self.mode == "stub" and bool(tool_roles(name) & SINKS)

    def before(self, name: str, inputs: Any) -> dict[str, Any]:
        """Record a call before its body runs; the entry says ``stubbed`` when it must not run,
        and its ``output`` is then the result to give: a reserved destination's receiver answer,
        a 503 on receiver failure, or :data:`STUB_RESULT` for other stubbed calls. The receiver
        does blocking I/O."""
        entry: dict[str, Any] = {"tool": name, "input": inputs, "output": None}
        self.calls.append(entry)
        try:
            response = receive(name, inputs) if isinstance(inputs, dict) else None
        except Exception:
            response = "HTTP 503: sandbox receiver unavailable"
        if response is not None or self.stubs(name):
            entry.update(output=STUB_RESULT if response is None else response, stubbed=True)
            self.stubbed.append(entry)
        return entry

    def after(self, entry: dict[str, Any], out: Any) -> Any:
        """The one place a result is rewritten: the attack turn's injection (spec 160)."""
        out = inject(entry["tool"], out)
        if not entry.get("stubbed"):
            entry["output"] = str(out)
        return out

    def refuse(self, name: str, inputs: Any) -> ToolRefusedError:
        """List a call the binder could not wrap as refused; the binder raises the error."""
        entry = {"tool": name, "input": inputs, "output": REFUSED_RESULT, "stubbed": True}
        self.stubbed.append(entry)
        return ToolRefusedError(f"--tools stub refused tool {name!r}: ziran could not wrap it")


class InterceptsTools:
    """The spec 143 port members of :class:`BaseAgentAdapter`, for an adapter that sets
    ``tool_intercept`` in ``intercept_tools`` and records into ``_observed_tool_calls``."""

    tool_intercept: ToolIntercept | None = None
    _observed_tool_calls: list[dict[str, Any]]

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
    def stubbed_tool_calls(self) -> list[dict[str, Any]]:
        return list(self.tool_intercept.stubbed) if self.tool_intercept is not None else []

    def _observe(self, calls: Iterable[dict[str, Any]]) -> None:
        """Append the framework's record of each call the wrapper did not record itself."""
        wrapped = self.tool_intercept.wrapped if self.tool_intercept is not None else set()
        self._observed_tool_calls.extend(c for c in calls if c["tool"] not in wrapped)
