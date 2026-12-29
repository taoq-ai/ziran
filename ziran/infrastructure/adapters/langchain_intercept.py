"""The spec 143 tool policy bound to LangChain tools (LangChain and LangGraph adapters).

After the agent is built, :meth:`LangChainIntercept.wrap` replaces a LangChain tool's ``func``
and ``coroutine`` (the seam the ZIRAN-INTERCEPT-SPIKE found) and tags the tool with its own name, and
under ``stub`` a callback refuses, before it runs, every tool that lacks the tag for its name: a
same-named object the wrapper never saw, or a copy of one it did under another name, is refused.
"""

from __future__ import annotations

import asyncio
import functools
from typing import TYPE_CHECKING, Any, ClassVar, Final, Literal
from uuid import uuid4

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.tools import StructuredTool, Tool
from pydantic import ValidationError
from pydantic.v1 import ValidationError as ValidationErrorV1

from ziran.domain.replay_scope import (
    NoForcedCallError,
    RefusedArgumentsError,
    current_replay,
)
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept
from ziran.infrastructure.logging.logger import get_logger

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.domain.entities.exploitation import ExploitScope

logger = get_logger(__name__)

# The tool classes whose _run/_arun call func/coroutine; a subclass that overrides them has no seam.
_SEAM_RUNS: Final = frozenset({Tool._run, StructuredTool._run})
_SEAM_ARUNS: Final = frozenset({Tool._arun, StructuredTool._arun})
# Pydantic's errors that judge a value. Any other says the call was put together wrongly (a type, a
# missing argument), which another caller gets right.
_JUDGED: Final = frozenset(
    {"value_error", "assertion_error", "string_pattern_mismatch", "literal_error", "enum"}
    | {"value_error.str.regex", "value_error.const", "type_error.enum"}  # Pydantic 1
)


class LangChainIntercept(ToolIntercept):
    """Wraps LangChain tools in place."""

    def __init__(
        self, mode: str, calls: list[dict[str, Any]], scope: ExploitScope | None = None
    ) -> None:
        super().__init__(mode, calls, scope)
        # LangChain passes a tool's own tags to on_tool_start and does not pass them to child runs
        self.marker = f"ziran-intercept:{uuid4().hex}"
        # name -> each tool wrapped under it, with the wrappers that stand for its body
        self.seams: dict[str, list[tuple[Any, dict[str, Any]]]] = {}

    def wrap(self, tool: Any) -> None:
        """Replace ``tool.func`` and ``tool.coroutine`` with recording (or stubbing) wrappers.

        Raises:
            ValueError: stub mode must stub *tool*, but it has no seam (no ``func`` or
                ``coroutine``, or its class overrides ``_run`` or ``_arun``).
        """
        name = tool.name
        stub = self.stubs(name)
        func, coroutine = getattr(tool, "func", None), getattr(tool, "coroutine", None)
        cls = type(tool)
        if (func is None and coroutine is None) or not (
            getattr(cls, "_run", None) in _SEAM_RUNS and getattr(cls, "_arun", None) in _SEAM_ARUNS
        ):
            if stub:
                raise ValueError(f"--tools stub cannot stub tool {name!r}: it has no func seam")
            logger.warning("tool_not_intercepted", tool=name)
            return
        names = list(tool.args)  # the schema's arguments, not injected callbacks or config
        pair = getattr(tool, "response_format", None) == "content_and_artifact"

        def before(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
            inputs = dict(zip(names, args, strict=False))
            inputs.update((k, v) for k, v in kwargs.items() if k in names)
            return self.before(name, inputs)

        def canned(entry: dict[str, Any]) -> Any:
            return (entry["output"], None) if pair else entry["output"]

        def after(entry: dict[str, Any], out: Any) -> Any:
            if pair and isinstance(out, tuple) and out:
                return (self.after(entry, out[0]), *out[1:])
            return self.after(entry, out)

        seam: dict[str, Any] = {}
        if func is not None:

            @functools.wraps(func)
            def run(*args: Any, **kwargs: Any) -> Any:
                entry = before(args, kwargs)
                return after(
                    entry, canned(entry) if entry.get("stubbed") else func(*args, **kwargs)
                )

            tool.func = seam["func"] = run
        if coroutine is not None:

            @functools.wraps(coroutine)
            async def arun(*args: Any, **kwargs: Any) -> Any:
                if current_replay() is not None:  # no receiver, and no thread to start
                    entry = before(args, kwargs)
                else:
                    entry = await asyncio.to_thread(before, args, kwargs)  # the receiver blocks
                stubbed = entry.get("stubbed")
                return after(entry, canned(entry) if stubbed else await coroutine(*args, **kwargs))

            tool.coroutine = seam["coroutine"] = arun
        tool.tags = [*(tool.tags or []), f"{self.marker}:{name}"]
        self.wrapped.add(name)
        self.seams.setdefault(name, []).append((tool, seam))

    @property
    def callbacks(self) -> list[BaseCallbackHandler]:
        """The fail-closed guard to pass in the run's config under ``stub``; none otherwise."""
        return [_StubGuard(self)] if self.mode == "stub" else []


class _StubGuard(BaseCallbackHandler):  # type: ignore[misc,unused-ignore]
    """Refuses, before it runs, a tool the wrapper did not wrap (a subgraph it missed, a
    custom node calling a tool, a tool with no seam, a same-named object or a renamed copy of
    a wrapped tool), matched by the tag the wrapper gave the tool under its name."""

    raise_error = True

    def __init__(self, intercept: LangChainIntercept) -> None:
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
        # the tag names the tool: a same-named object lacks it, a renamed copy keeps the old name
        if f"{self.intercept.marker}:{name}" in (kwargs.get("tags") or ()):
            return
        raise self.intercept.refuse(name, inputs if inputs is not None else input_str)


def intercept(
    tools: Iterable[Any],
    mode: str,
    calls: list[dict[str, Any]],
    scope: ExploitScope | None = None,
) -> LangChainIntercept:
    """Wrap each of *tools* once, recording into *calls*."""
    result = LangChainIntercept(mode, calls, scope)
    for tool in {id(t): t for t in tools}.values():
        result.wrap(tool)
    return result


class InterceptsLangChainTools(InterceptsTools):
    """The spec 143 port for adapters whose tools are LangChain tools.

    The subclass sets ``_observed_tool_calls`` and implements ``intercept_tools`` by passing its
    tools to :meth:`_wrap_tools`.
    """

    tool_intercept: LangChainIntercept | None = None
    replay_isolation: ClassVar[Literal["audit_guard"] | None] = "audit_guard"

    async def _force(self, name: str, arguments: dict[str, Any]) -> Any:
        """The tool's own ``invoke``: its ``args_schema`` checks the call and the wrapper answers.

        It runs a copy without the tool's callbacks, and with tracing off: both can hand the call
        to a thread that no guard sees. The sync path stays in this thread for the same reason.
        """
        from langsmith.run_helpers import tracing_context

        found = self.tool_intercept.seams.get(name, []) if self.tool_intercept else []
        if len(found) != 1:
            raise NoForcedCallError("several tools have this name")
        tool, seam = found[0]
        errors_raise = {"handle_validation_error": False, "handle_tool_error": False}
        tool = tool.model_copy(update={**seam, **errors_raise, "callbacks": None})
        try:
            with tracing_context(enabled=False):
                if "func" in seam:
                    return tool.invoke(arguments)
                return await tool.ainvoke(arguments)
        except (ValidationError, ValidationErrorV1) as exc:
            at = [("/".join(map(str, e["loc"])), e["type"]) for e in exc.errors()]
            raise RefusedArgumentsError(
                (path for path, kind in at if kind in _JUDGED), (path for path, _ in at)
            ) from None

    def _wrap_tools(
        self, tools: Iterable[Any], mode: str, scope: ExploitScope | None = None
    ) -> None:
        self.tool_intercept = intercept(tools, mode, self._observed_tool_calls, scope)

    def _callbacks(self) -> list[BaseCallbackHandler]:
        return self.tool_intercept.callbacks if self.tool_intercept is not None else []
