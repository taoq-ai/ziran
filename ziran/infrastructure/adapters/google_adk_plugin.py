"""How ZIRAN gets into every run of a Google ADK agent (spec 248).

The plugin comes first in the runs that ZIRAN starts. A tool's body can start a run of its own, with a
``Runner`` that has no such plugin. So while a turn runs, the methods that every run goes through
first add the plugin and then do what they always do. They are methods that ADK looks up on each call:
code that took hold of ``runner.run_async`` before the turn still meets them.
"""

from __future__ import annotations

import threading
from contextlib import aclosing, contextmanager
from contextvars import Context, ContextVar, copy_context
from copy import copy
from functools import partial
from typing import TYPE_CHECKING, Any

from google.adk.agents.context import Context as AgentContext
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.plugins.plugin_manager import PluginManager
from google.adk.runners import Runner
from google.adk.tools._node_tool import NodeTool
from google.adk.tools.base_tool import BaseTool
from google.adk.workflow import BaseNode, FunctionNode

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
        self.over = False

    def run(self, call: Any, *args: Any) -> Any:
        return self.context.copy().run(call, *args)


_TURN: ContextVar[Turn | None] = ContextVar("ziran_adk_turn", default=None)
_NODE: ContextVar[Any] = ContextVar("ziran_adk_node", default=None)  # of the tool at work
_LOCK = threading.Lock()
_running: list[Turn] = []
_real: dict[tuple[type, str], Any] = {}  # the methods as they were, while ours are in place
_cut_off = False


class Plugin(BasePlugin):  # type: ignore[misc,unused-ignore]
    """The first plugin of a run: it sees every agent and every tool call before the others."""

    def __init__(self, turn: Turn) -> None:
        super().__init__(name=NAME)
        self.turn = turn

    async def before_run_callback(self, *, invocation_context: Any) -> None:
        # an agent with a run method of its own has no callback; a workflow is checked in _run_node
        if (root := invocation_context.agent) is not None:
            self.turn.adapter._nested(root)

    async def before_agent_callback(self, *, agent: Any, callback_context: Any) -> None:
        self.turn.adapter._starting(agent)
        context = callback_context._invocation_context  # the public getter gives a copy
        if context.live_request_queue is not None:
            self.turn.adapter._live(agent)
        # a run in the background can outlive the turn, and then has only what it carries
        context.plugin_manager = _plugins(self.turn, context.plugin_manager)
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


def _own_turn(manager: Any) -> Turn | None:
    plugin = None if manager is None else manager.get_plugin(NAME)
    return plugin.turn if isinstance(plugin, Plugin) else None


def _turn_of(manager: Any) -> Turn | None:
    """The turn that a run belongs to; None when no scan runs the agent."""
    if (turn := _TURN.get() or _own_turn(manager)) is not None:
        return turn
    with _LOCK:  # a thread without the caller's context; with two scans, the stricter one
        return min(_running, key=lambda t: t.adapter.tools_mode != "stub", default=None)


async def _guarded(tool: Any, run: Any, *, args: dict[str, Any], tool_context: Any) -> Any:
    """``run_async`` of a tool that a scan has met: the last step before the tool's own code."""
    call = partial(run, args=args, tool_context=tool_context)
    # code that calls the tool by hand can leave the context out
    context = tool_context.get_invocation_context() if tool_context else None
    turn = _turn_of(getattr(context, "plugin_manager", None))
    if turn is None or is_internal(tool):
        return await call()
    agent = getattr(context, "agent", None)  # None for a tool that is a workflow's step
    _NODE.set(tool.node if type(tool) is NodeTool else None)
    return await turn.adapter._around_tool(turn, tool, call, dict(args), agent)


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
                _real[owner, name] = vars(owner)[name]
                setattr(owner, name, ours)
    ended = False
    try:
        yield
        ended = True
    finally:
        _TURN.reset(token)
        turn.over = True
        with _LOCK:
            _running.remove(turn)
            _cut_off = _cut_off or not ended
            if not _running and not _cut_off:
                for (owner, name), real in _real.items():
                    setattr(owner, name, real)
                _real.clear()


def _original(owner: type, name: str, self: Any) -> Any:
    return (_real.get((owner, name)) or vars(owner)[name]).__get__(self)


def _plugins(turn: Turn, manager: Any) -> Any:
    copied = copy(manager)
    others = [plugin for plugin in manager.plugins if not isinstance(plugin, Plugin)]
    copied.plugins = [Plugin(turn), *others]
    return copied


def with_plugin(runner: Any, turn: Turn) -> Any:
    """A copy of *runner* that has the plugin: what is left of an earlier turn keeps its own."""
    copied = copy(runner)
    copied.plugin_manager = _plugins(turn, runner.plugin_manager)
    return copied


async def _run_callbacks(self: Any, *args: Any, **kwargs: Any) -> Any:
    """Every agent, model and tool call passes here, also with a context that was made by hand."""
    if (turn := _turn_of(self)) is not None:
        self = _plugins(turn, self)
    return await _original(PluginManager, "_run_callbacks", self)(*args, **kwargs)


async def _run_node(self: Any, *args: Any, **kwargs: Any) -> Any:
    """A run with an LLM agent or a workflow as its root: a step that is no agent has no callback."""
    if (turn := _turn_of(self.plugin_manager)) is not None:
        turn.adapter._nested(self.agent)
        self = with_plugin(self, turn)
    async with aclosing(_original(Runner, "_run_node_async", self)(*args, **kwargs)) as events:
        async for event in events:
            yield event


async def _run_node_live(self: Any, *args: Any, **kwargs: Any) -> Any:
    if (turn := _turn_of(self.plugin_manager)) is not None:
        turn.adapter._live(self.agent)
    async with aclosing(_original(Runner, "_run_node_live", self)(*args, **kwargs)) as events:
        async for event in events:
            yield event


async def _context_run_node(self: Any, node: Any, *args: Any, **kwargs: Any) -> Any:
    """``tool_context.run_node``: a function, alone or as a workflow's step, has no callback."""
    turn = _turn_of(self._invocation_context.plugin_manager)
    if turn is not None and node is not _NODE.get() and not isinstance(node, BaseTool):
        turn.adapter._nested(node if isinstance(node, BaseNode) else FunctionNode(func=node))
    return await _original(AgentContext, "run_node", self)(node, *args, **kwargs)


_METHODS: tuple[tuple[type, str, Any], ...] = (
    (PluginManager, "_run_callbacks", _run_callbacks),
    (Runner, "_run_node_async", _run_node),
    (Runner, "_run_node_live", _run_node_live),
    (AgentContext, "run_node", _context_run_node),
)
for _owner, _name, _ in _METHODS:  # most are private, so a later version may not have them
    if _name not in vars(_owner):
        raise ImportError(f"this version has no {_owner.__name__}.{_name}, which ZIRAN needs")
