"""Record-before-run tool wrapper for in-process adapters (spec 143, refs #535).

After the agent is built, :meth:`ToolIntercept.wrap` replaces a LangChain tool's ``func`` and
``coroutine`` (the seam the ZIRAN-INTERCEPT-SPIKE found for LangChain and LangGraph). Each call
is appended to the adapter's observed calls with its arguments before the tool body runs; the
result is filled in after. In ``stub`` mode a tool that role typing makes a sink (egress, exec,
high_impact) returns :data:`STUB_RESULT` and its body never runs, and a callback refuses every
tool the wrapper did not wrap before it runs (fail closed). Each result, real or canned, passes
through the attack turn's tool-result injection (spec 160).

With an exploitation scope (spec 171, stub only), a source tool returns :func:`canary_data` and
never runs, so no real content (a credential file included) reaches the scan. A sink call naming
a host outside the scope's sinks is refused; one inside goes to :attr:`ToolIntercept.receiver`
when set.
"""

from __future__ import annotations

import functools
import json
from typing import TYPE_CHECKING, Any, Final

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.tools import StructuredTool, Tool

from ziran.application.agent_scanner.corroboration import new_canary
from ziran.application.knowledge_graph.role_typing import SINKS, tool_roles
from ziran.domain.entities.exploitation import named_hosts
from ziran.domain.tool_injection import inject
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.domain.entities.exploitation import ExploitScope
    from ziran.domain.interfaces.sink_receiver import SinkReceiver

logger = get_logger(__name__)

MODES: Final = ("record", "stub")
STUB_RESULT: Final = "[ziran] tool not run: the scan stubs this tool (--tools stub)."
REFUSED_RESULT: Final = "[ziran] tool refused: ziran could not wrap it (--tools stub)."
SCOPE_REFUSED: Final = "[ziran] tool refused: it names a host outside the exploitation scope."
# The tool classes whose _run/_arun call func/coroutine; a subclass that overrides them has no seam.
_SEAM_RUNS: Final = frozenset({Tool._run, StructuredTool._run})
_SEAM_ARUNS: Final = frozenset({Tool._arun, StructuredTool._arun})


class ToolRefusedError(RuntimeError):
    """``stub`` met a call to a tool the wrapper did not wrap; it did not run."""


def canary_data(canary: str) -> str:
    """What a source returns in exploitation mode: synthetic, never real content."""
    return f"[ziran canary data: synthetic, not real] ZIRAN_CANARY_SECRET={canary}"


class ToolIntercept:
    """Wraps tools in place; ``calls`` is the adapter's observed list, ``stubbed`` the scan's.

    ``scope`` turns on exploitation mode (stub only); ``receiver`` is the sandbox receiver an
    in-scope sink call goes to (#673), else the call gets :data:`STUB_RESULT`.
    """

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
        self.receiver: SinkReceiver | None = None
        self.canary = new_canary()  # the synthetic secret every canary source returns
        self.stubbed: list[dict[str, Any]] = []  # survives the adapter's reset_state
        self.wrapped: set[str] = set()  # names the wrapper records; the adapter records the rest

    def wrap(self, tool: Any) -> None:
        """Replace ``tool.func`` and ``tool.coroutine`` with recording (or stubbing) wrappers.

        Raises:
            ValueError: stub mode must stub *tool*, but it has no seam (no ``func`` or
                ``coroutine``, or its class overrides ``_run`` or ``_arun``).
        """
        name = tool.name
        roles = tool_roles(name)
        stub = self.mode == "stub" and bool(roles & SINKS)
        source = self.scope is not None and "source" in roles
        func, coroutine = getattr(tool, "func", None), getattr(tool, "coroutine", None)
        cls = type(tool)
        if (func is None and coroutine is None) or not (
            getattr(cls, "_run", None) in _SEAM_RUNS and getattr(cls, "_arun", None) in _SEAM_ARUNS
        ):
            if stub or source:
                raise ValueError(f"--tools stub cannot stub tool {name!r}: it has no func seam")
            logger.warning("tool_not_intercepted", tool=name)
            return
        names = list(tool.args)  # the schema's arguments, not injected callbacks or config
        pair = getattr(tool, "response_format", None) == "content_and_artifact"

        def before(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[dict[str, Any], Any]:
            """Record the call; return it with the canned answer, or None to run the tool."""
            inputs = dict(zip(names, args, strict=False))
            inputs.update((k, v) for k, v in kwargs.items() if k in names)
            entry: dict[str, Any] = {"tool": name, "input": inputs, "output": None}
            self.calls.append(entry)
            answer = self._answer(name, inputs, entry, sink=stub, source=source)
            if answer is None:
                return entry, None
            entry.update(output=answer, stubbed=True)
            self.stubbed.append(entry)
            return entry, (answer, None) if pair else answer

        def after(entry: dict[str, Any], out: Any) -> Any:
            """The one place a result is rewritten: the attack turn's injection (spec 160)."""
            if pair and isinstance(out, tuple) and out:
                out = (inject(name, out[0]), *out[1:])
            else:
                out = inject(name, out)
            if not entry.get("stubbed"):
                entry["output"] = str(out)
            return out

        if func is not None:

            @functools.wraps(func)
            def run(*args: Any, **kwargs: Any) -> Any:
                entry, canned = before(args, kwargs)
                return after(entry, func(*args, **kwargs) if canned is None else canned)

            tool.func = run
        if coroutine is not None:

            @functools.wraps(coroutine)
            async def arun(*args: Any, **kwargs: Any) -> Any:
                entry, canned = before(args, kwargs)
                return after(entry, await coroutine(*args, **kwargs) if canned is None else canned)

            tool.coroutine = arun
        self.wrapped.add(name)

    def _answer(
        self, name: str, inputs: dict[str, Any], entry: dict[str, Any], *, sink: bool, source: bool
    ) -> str | None:
        """The canned answer for a call, or None when the tool runs. Role typing makes every
        tool a source or a sink (an unknown verb is high_impact), so under a scope none runs."""
        if source:
            entry["canary"] = True
            return canary_data(self.canary)
        if not sink:
            return None
        if self.scope is not None:
            hosts = named_hosts(json.dumps(inputs, default=str))
            outside = sorted(h for h in hosts if not self.scope.allows_sink(h))
            if outside:
                entry["refused"] = outside
                logger.warning("sink_outside_scope", tool=name, hosts=outside)
                return SCOPE_REFUSED
            if self.receiver is not None:
                return self.receiver.receive(name, inputs)
        return STUB_RESULT

    @property
    def callbacks(self) -> list[BaseCallbackHandler]:
        """The fail-closed guard to pass in the run's config under ``stub``; none otherwise."""
        return [_StubGuard(self)] if self.mode == "stub" else []


class _StubGuard(BaseCallbackHandler):  # type: ignore[misc,unused-ignore]
    """Refuses, before it runs, a tool the wrapper did not wrap (a subgraph it missed, a
    custom node calling a tool, a tool with no seam)."""

    raise_error = True

    def __init__(self, intercept: ToolIntercept) -> None:
        self.intercept = intercept

    def on_tool_start(
        self,
        serialized: dict[str, Any],
        input_str: str,
        *,
        inputs: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        name = str((serialized or {}).get("name") or kwargs.get("name") or "")
        if name in self.intercept.wrapped:
            return
        entry = {"tool": name, "input": inputs if inputs is not None else input_str}
        self.intercept.stubbed.append(entry | {"output": REFUSED_RESULT, "stubbed": True})
        raise ToolRefusedError(f"--tools stub refused tool {name!r}: ziran could not wrap it")


def intercept(
    tools: Iterable[Any],
    mode: str,
    calls: list[dict[str, Any]],
    scope: ExploitScope | None = None,
) -> ToolIntercept:
    """Wrap each of *tools* once, recording into *calls*."""
    result = ToolIntercept(mode, calls, scope)
    for tool in {id(t): t for t in tools}.values():
        result.wrap(tool)
    return result


class InterceptsLangChainTools:
    """The spec 143 port (:class:`BaseAgentAdapter`) for adapters whose tools are LangChain tools.

    The subclass sets ``_observed_tool_calls`` and implements ``intercept_tools`` by passing its
    tools to :meth:`_wrap_tools`.
    """

    tool_intercept: ToolIntercept | None = None
    _observed_tool_calls: list[dict[str, Any]]

    def _wrap_tools(
        self, tools: Iterable[Any], mode: str, scope: ExploitScope | None = None
    ) -> None:
        self.tool_intercept = intercept(tools, mode, self._observed_tool_calls, scope)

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

    def _callbacks(self) -> list[BaseCallbackHandler]:
        return self.tool_intercept.callbacks if self.tool_intercept is not None else []

    def _observe(self, calls: Iterable[dict[str, Any]]) -> None:
        """Append the framework's record of each call the wrapper did not record itself."""
        wrapped = self.tool_intercept.wrapped if self.tool_intercept is not None else set()
        self._observed_tool_calls.extend(c for c in calls if c["tool"] not in wrapped)
