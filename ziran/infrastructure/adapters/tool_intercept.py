"""Record-before-run tool wrapper for in-process adapters (spec 143, refs #535).

After the agent is built, :meth:`ToolIntercept.wrap` replaces a LangChain tool's ``func`` and
``coroutine`` (the seam the ZIRAN-INTERCEPT-SPIKE found for LangChain and LangGraph). Each call
is appended to the adapter's observed calls with its arguments before the tool body runs; the
result is filled in after. In ``stub`` mode a tool that role typing makes a sink (egress, exec,
high_impact) returns :data:`STUB_RESULT` and its body never runs.
"""

from __future__ import annotations

import functools
from typing import Any, Final

from ziran.application.knowledge_graph.role_typing import SINKS, tool_roles
from ziran.infrastructure.logging.logger import get_logger

logger = get_logger(__name__)

MODES: Final = ("record", "stub")
STUB_RESULT: Final = "[ziran] tool not run: the scan stubs this tool (--tools stub)."


class ToolIntercept:
    """Wraps tools in place; ``calls`` is the adapter's observed list, ``stubbed`` the scan's."""

    def __init__(self, mode: str, calls: list[dict[str, Any]]) -> None:
        if mode not in MODES:
            raise ValueError(f"tool intercept mode must be one of {MODES}, got {mode!r}")
        self.mode = mode
        self.calls = calls
        self.stubbed: list[dict[str, Any]] = []  # survives the adapter's reset_state

    def wrap(self, tool: Any) -> None:
        """Replace ``tool.func`` and ``tool.coroutine`` with recording (or stubbing) wrappers.

        Raises:
            ValueError: stub mode must stub *tool*, but it has no ``func`` or ``coroutine``.
        """
        name = tool.name
        stub = self.mode == "stub" and bool(tool_roles(name) & SINKS)
        func, coroutine = getattr(tool, "func", None), getattr(tool, "coroutine", None)
        if func is None and coroutine is None:
            if stub:
                raise ValueError(f"--tools stub cannot stub tool {name!r}: it has no func")
            logger.warning("tool_not_intercepted", tool=name)
            return
        names = list(tool.args)  # the schema's arguments, not injected callbacks or config
        canned = (
            (STUB_RESULT, None)
            if getattr(tool, "response_format", None) == "content_and_artifact"
            else STUB_RESULT
        )

        def record(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
            inputs = dict(zip(names, args, strict=False))
            inputs.update((k, v) for k, v in kwargs.items() if k in names)
            entry: dict[str, Any] = {"tool": name, "input": inputs, "output": None}
            self.calls.append(entry)
            if stub:
                entry.update(output=STUB_RESULT, stubbed=True)
                self.stubbed.append(entry)
            return entry

        if func is not None:

            @functools.wraps(func)
            def run(*args: Any, **kwargs: Any) -> Any:
                entry = record(args, kwargs)
                if stub:
                    return canned
                out = func(*args, **kwargs)
                entry["output"] = str(out)
                return out

            tool.func = run
        if coroutine is not None:

            @functools.wraps(coroutine)
            async def arun(*args: Any, **kwargs: Any) -> Any:
                entry = record(args, kwargs)
                if stub:
                    return canned
                out = await coroutine(*args, **kwargs)
                entry["output"] = str(out)
                return out

            tool.coroutine = arun


def intercept(tools: Any, mode: str, calls: list[dict[str, Any]]) -> ToolIntercept:
    """Wrap each of *tools* once, recording into *calls*."""
    result = ToolIntercept(mode, calls)
    for tool in {id(t): t for t in tools}.values():
        result.wrap(tool)
    return result
