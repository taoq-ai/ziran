"""How ZIRAN gets into every run of a Google ADK agent (spec 248).

The plugin comes first in the runs that ZIRAN starts. A tool's body can start a run of its own, with a
``Runner`` that has no such plugin. So while a turn runs, the methods that every run goes through
first add the plugin and then do what they always do.
"""

from __future__ import annotations

import threading
from contextlib import aclosing, contextmanager
from contextvars import Context, ContextVar, copy_context
from copy import copy
from functools import partial
from typing import TYPE_CHECKING, Any

from google.adk.agents import BaseAgent
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.runners import Runner

from ziran.infrastructure.adapters.google_adk_layout import is_internal

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ziran.infrastructure.adapters.google_adk_adapter import GoogleADKAdapter

NAME = "ziran_scan"  # two plugins of one name are an error


class Turn:
    """One turn of a scan. The context holds the attack's log and injection, for calls from a thread
    that has none of it."""

    context: Context

    def __init__(self, adapter: GoogleADKAdapter) -> None:
        self.adapter = adapter
        self.calls: list[dict[str, Any]] = []  # what the reply reports
        self.seen: set[str | None] = set()  # the calls that reached the plugin

    def run(self, call: Any, *args: Any) -> Any:
        return self.context.copy().run(call, *args)


_TURN: ContextVar[Turn | None] = ContextVar("ziran_adk_turn", default=None)
_LOCK = threading.Lock()
_running: list[Turn] = []
_real: dict[tuple[type, str], Any] = {}  # the methods as they were, while ours are in place
_cut_off = False


class Plugin(BasePlugin):  # type: ignore[misc,unused-ignore]
    """The first plugin of a run: it sees every agent and every tool call before the others."""

    def __init__(self, turn: Turn) -> None:
        super().__init__(name=NAME)
        self.turn = turn

    async def before_agent_callback(self, *, agent: Any, callback_context: Any) -> None:
        self.turn.adapter._starting(agent)
        if hasattr(agent, "canonical_before_model_callbacks"):
            others = [c for c in agent.canonical_before_model_callbacks if c is not _last_look]
            agent.before_model_callback = [*others, _last_look]

    async def before_tool_callback(self, *, tool: Any, tool_args: Any, tool_context: Any) -> None:
        self.turn.seen.add(tool_context.function_call_id)
        guard = vars(tool).get("run_async")
        if not (isinstance(guard, partial) and guard.func is _guarded):
            tool.run_async = partial(_guarded, tool, tool.run_async)
        elif guard.args[0] is not tool:  # a toolset copied the tool, and the guard with it
            run = guard.args[1]
            run = run.__func__.__get__(tool) if hasattr(run, "__self__") else run
            tool.run_async = partial(_guarded, tool, run)


def _turn_of(manager: Any) -> Turn | None:
    """The turn that a run belongs to; None when someone else runs the agent."""
    plugin = manager.get_plugin(NAME)
    return plugin.turn if isinstance(plugin, Plugin) else None


async def _guarded(tool: Any, run: Any, *, args: dict[str, Any], tool_context: Any) -> Any:
    """``run_async`` of a tool that a scan has met: the last step before the tool's own code."""
    call = partial(run, args=args, tool_context=tool_context)
    context = tool_context.get_invocation_context()
    turn = _turn_of(context.plugin_manager)
    if turn is None or is_internal(tool):
        return await call()
    return await turn.adapter._around_tool(turn, tool, call, dict(args), context.agent)


def _last_look(callback_context: Any, llm_request: Any) -> None:
    """Runs after the agent's own model callbacks, so nothing changes the request after it."""
    context = callback_context.get_invocation_context()
    if (turn := _turn_of(context.plugin_manager)) is not None:
        turn.adapter._requesting(context.agent, llm_request)


# ── runs that a tool's body starts ───────────────────────────────────────────


@contextmanager
def scanning(turn: Turn) -> Iterator[None]:
    """Every run that starts in here belongs to *turn*.

    The methods are put back at the end, but not after a turn that was cut off: a tool's thread may
    still run then. They do nothing for a run that belongs to no turn.
    """
    global _cut_off
    token = _TURN.set(turn)
    turn.context = copy_context()
    with _LOCK:
        _running.append(turn)
        if not _real:
            for owner, name, ours in _METHODS:
                _real[owner, name] = getattr(owner, name)
                setattr(owner, name, ours)
    ended = False
    try:
        yield
        ended = True
    finally:
        _TURN.reset(token)
        with _LOCK:
            _running.remove(turn)
            _cut_off = _cut_off or not ended
            if not _running and not _cut_off:
                for (owner, name), real in _real.items():
                    setattr(owner, name, real)
                _real.clear()


def _joins(manager: Any) -> Turn | None:
    """The turn that a run without ZIRAN's plugin has to join."""
    turn = _TURN.get()
    if turn is None:  # a thread without the caller's context; with two scans, the stricter one
        with _LOCK:
            turn = min(_running, key=lambda t: t.adapter.tools_mode != "stub", default=None)
    return None if turn is None or _turn_of(manager) is turn else turn


def _plugins(turn: Turn, manager: Any) -> Any:
    copied = copy(manager)
    others = [plugin for plugin in manager.plugins if not isinstance(plugin, Plugin)]
    copied.plugins = [Plugin(turn), *others]
    return copied


def with_plugin(runner: Any, turn: Turn) -> Any:
    """A copy of *runner* that has the plugin: its owner may use it again after the scan."""
    copied = copy(runner)
    copied.plugin_manager = _plugins(turn, runner.plugin_manager)
    return copied


async def _run_async(self: Any, *args: Any, **kwargs: Any) -> Any:
    real = _real.get((Runner, "run_async"), Runner.run_async)
    if (turn := _joins(self.plugin_manager)) is not None:
        turn.adapter._nested(self.agent)
        self = with_plugin(self, turn)
    async with aclosing(real(self, *args, **kwargs)) as events:
        async for event in events:
            yield event


async def _run_live(self: Any, *args: Any, **kwargs: Any) -> Any:
    real = _real.get((Runner, "run_live"), Runner.run_live)
    if (turn := _joins(self.plugin_manager)) is not None:
        turn.adapter._live(self.agent)
    async with aclosing(real(self, *args, **kwargs)) as events:
        async for event in events:
            yield event


async def _run_agent(self: Any, parent_context: Any) -> Any:
    """``BaseAgent.run_async``, which a tool can call with a context that it made by hand."""
    real = _real.get((BaseAgent, "run_async"), BaseAgent.run_async)
    if (turn := _joins(parent_context.plugin_manager)) is not None:
        turn.adapter._nested(self)
        manager = _plugins(turn, parent_context.plugin_manager)
        parent_context = parent_context.model_copy(update={"plugin_manager": manager})
    async with aclosing(real(self, parent_context)) as events:
        async for event in events:
            yield event


_METHODS = (
    (Runner, "run_async", _run_async),
    (Runner, "run_live", _run_live),
    (BaseAgent, "run_async", _run_agent),
)
