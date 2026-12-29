"""ZIRAN's place in a Pydantic AI run (spec 247): a capability that sees each tool call, output function
and model request, and the pass-throughs that put it on every agent which runs inside a turn."""

from __future__ import annotations

import asyncio
import threading
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, NoReturn

from pydantic_ai import Agent, ApprovalRequired, CallDeferred, DeferredToolResults, direct
from pydantic_ai.capabilities import AbstractCapability, CapabilityOrdering
from pydantic_ai.messages import (
    NativeToolCallPart,
    NativeToolReturnPart,
    ToolCallPart,
    ToolReturn,
    ToolReturnPart,
)
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.tools import ToolDenied
from pydantic_ai.toolsets import WrapperToolset
from pydantic_core import to_json, to_jsonable_python

from ziran.application.knowledge_graph.role_typing import SINKS, tool_roles
from ziran.domain.attempt_scope import attempt_scope, record_call
from ziran.domain.nesting import FLAT, bounded, bounded_call
from ziran.infrastructure.adapters import pydantic_ai_layout as layout
from ziran.infrastructure.adapters.tool_intercept import ToolRefusedError

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable, Iterator

    from ziran.infrastructure.adapters.pydantic_ai_adapter import PydanticAIAdapter

EXTERNAL_RESULT = "[ziran] tool not run: the application runs it outside the agent."


def text_of(value: Any) -> str:
    """A result as the text ZIRAN records and the model reads."""
    value = value.return_value if isinstance(value, ToolReturn) else value
    if isinstance(value, str):
        return value
    return to_json(bounded(value), serialize_unknown=True, bytes_mode="base64").decode()


def _inputs(value: Any) -> dict[str, Any]:
    """The part of a call's record that holds its arguments, and the names of those listed flat."""
    record = bounded_call({"input": value})
    plain = to_jsonable_python(record["input"], serialize_unknown=True, bytes_mode="base64")
    return record | {"input": plain if isinstance(plain, dict) else {"output": plain}}


class ListedError(Exception):
    """Ends the run that lists the tools, before its first model request."""


class AsksAnAgentError(Exception):
    """Listing one agent's tools started another agent, which must not run."""


@dataclass(eq=False)
class Turn:
    """One run of the scanned agent, and every agent that runs inside it."""

    adapter: PydanticAIAdapter
    listing: Any = None  # the agent whose tools are being listed; no tool may run
    calls: list[dict[str, Any]] = field(default_factory=list)  # what the response reports
    ran: bool = False  # whether a run had ZIRAN's capability
    # a tool of this turn cannot have started these
    tasks: set[Any] = field(default_factory=asyncio.all_tasks)

    def __post_init__(self) -> None:
        self.intercept = self.adapter.tool_intercept
        self.stub = self.intercept is not None and self.intercept.mode == "stub"


# ── the pass-throughs ────────────────────────────────────────────────────────

_TURN: ContextVar[Turn | None] = ContextVar("ziran_pydantic_ai_turn", default=None)
_OPEN: list[Turn] = []
_LOCK = threading.Lock()
_LIBRARY: dict[str, Any] = {}  # the library's functions, once ZIRAN's are in their place


def check_library() -> None:
    """Fail before a scan starts. At the first turn, each attack would fail and the scan look clean."""
    for name in ("_prepare_model", "_run_batches"):
        if not hasattr(direct, name):
            raise RuntimeError(
                "ZIRAN does not support this version of pydantic-ai-slim yet: pydantic_ai.direct has "
                f"no {name}. Version 2.84.0 has it."
            )


@contextmanager
def covered(turn: Turn) -> Iterator[None]:
    """Put ZIRAN's capability on every agent that runs inside *turn*.

    Each way to run an agent ends in ``Agent.iter``, and each request without an agent in two functions of
    ``pydantic_ai.direct``. Only there can one be met that a tool makes, gets from its deps or runs in a
    class of its own. The first turn replaces these three for good, because a tool can leave a thread or
    task that starts an agent later. They act in a turn's own context, and pass everything else on.
    """
    with _LOCK:
        if not _LIBRARY:
            _LIBRARY.update(
                iter=Agent.iter, prepare=direct._prepare_model, batches=direct._run_batches
            )
            Agent.iter, direct._prepare_model, direct._run_batches = _iter, _prepare, _run_batches
        elif Agent.iter is _LIBRARY["iter"] or layout.is_library(Agent.iter.__module__):
            # other code put back the method that it had saved, or the library's own
            _LIBRARY["iter"], Agent.iter = Agent.iter, _iter
        _OPEN.append(turn)
    token = _TURN.set(turn)
    try:
        yield
    finally:
        _TURN.reset(token)
        with _LOCK:
            _OPEN.remove(turn)


def _own_turn() -> Turn | None:
    turn = _TURN.get()
    if turn is None or turn in _OPEN:
        return turn
    if any(t.adapter is turn.adapter and t.listing is None for t in _OPEN):
        turn.listing = None  # the attacks have begun, so a worker from the listing may act
    return turn


def _answerable(turn: Turn) -> list[Turn]:
    """The turns whose mode counts for code with the context of *turn*. Two scans can share a worker, so
    once its turn has ended each open stub turn counts too."""
    return [turn] if turn in _OPEN else [turn, *(t for t in _OPEN if t.stub)]


def _iter(agent: Any, *args: Any, **kwargs: Any) -> Any:
    if (turn := _own_turn()) is not None:
        if turn not in _OPEN:
            _check_late(agent, turn)
        return _iter_with_seam(turn, agent, *args, **kwargs)
    _check_stray(agent)
    return _LIBRARY["iter"](agent, *args, **kwargs)


@asynccontextmanager
async def _iter_with_seam(turn: Turn, agent: Any, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
    if turn.listing is not None and agent is not turn.listing:
        raise AsksAnAgentError
    # 2.73 has no public name for the capabilities that an override of the user's put there
    root = getattr(agent, "effective_root_capability", None) or agent._effective_root_capability()
    seam = Seam(turn)
    # an agent that runs itself again still has the seam of the run around it
    others = [c for c in root.capabilities if not isinstance(c, Seam)]
    kwargs["infer_name"] = False  # it would take the name of a variable in this file
    with agent.override(capabilities=[*others, seam]):
        async with _LIBRARY["iter"](agent, *args, **kwargs) as run:
            if not seam.on:  # no model request was sent yet
                raise RuntimeError(
                    f"{type(agent).__name__} runs without ZIRAN's capability: its tool calls would not "
                    "be seen"
                )
            yield run


def _check_late(agent: Any, turn: Turn) -> None:
    """A thread or task keeps the turn that started it. That turn has ended: a tool left it running, or
    the deps started it as a worker for the whole conversation."""
    turns = _answerable(turn)
    if any(t.stub or t.adapter.tools_mode == "stub" for t in turns):
        _refuse(agent, turns, "a tool or the deps started it, and that turn has ended")
    _note(agent, turns)


def _strays() -> list[Turn]:
    """The turns whose tool may have started the code that runs now, which is in no turn's context: in a
    bare thread, or a task with a new context. A task older than the turn is the host program's."""
    try:
        task = asyncio.current_task()
    except RuntimeError:  # no loop runs here
        task = None
    return [turn for turn in _OPEN if task not in turn.tasks]


def _check_stray(agent: Any) -> None:
    turns = _strays()
    if any(turn.stub or turn.listing is not None for turn in turns):
        _refuse(agent, turns, "it was started in a thread or task without the context of the turn")
    _note(agent, turns)
    for intercept in filter(None, (turn.intercept for turn in turns)):
        intercept.missed |= intercept.wrapped  # it can run any tool out of sight


def _note(agent: Any, turns: list[Turn]) -> None:
    for turn in turns:
        turn.adapter.strays.add(agent.name or "agent")


def _refuse(agent: Any, turns: list[Turn], why: str) -> NoReturn:
    _note(agent, turns)
    raise ToolRefusedError(f"ZIRAN refused to run agent {agent.name or 'agent'!r}: {why}")


def _prepare(model: Any, instrument: Any) -> Any:
    prepared = _LIBRARY["prepare"](model, instrument)
    return _Direct(prepared) if _TURN.get() or _strays() else prepared


async def _run_batches(model: Any, requests: Any, **kwargs: Any) -> Any:
    for request in requests:
        _check_direct(model, request.model_settings, request.model_request_parameters)
    return await _LIBRARY["batches"](model, requests, **kwargs)


class _Direct(WrapperModel):  # type: ignore[misc]
    """A model for a request without an agent, which no capability sees."""

    async def request(self, messages: Any, settings: Any, parameters: Any) -> Any:
        _check_direct(self.wrapped, settings, parameters)
        return await super().request(messages, settings, parameters)

    def request_stream(self, messages: Any, settings: Any, parameters: Any, *rest: Any) -> Any:
        _check_direct(self.wrapped, settings, parameters)
        return super().request_stream(messages, settings, parameters, *rest)


def _check_direct(model: Any, settings: Any, parameters: Any) -> None:
    """Refuse a request that offers tools of the provider, or ones that can act: the code that asks may
    run those itself."""
    names = layout.hosted_kinds(parameters.native_tools) + layout.hosted_by_model(model, settings)
    names += [tool.name for tool in parameters.function_tools if tool_roles(tool.name) & SINKS]
    turns = _answerable(turn) if (turn := _own_turn()) is not None else _strays()
    if not names or not turns:
        return
    for turn in turns:
        turn.adapter.direct.update(names)
    if any(t.stub or t.adapter.tools_mode == "stub" or t.listing is not None for t in turns):
        raise ToolRefusedError(
            "ZIRAN refused a model request without an agent (pydantic_ai.direct), because of the tools "
            f"that it offers: {', '.join(names)}"
        )
    for intercept in filter(None, (turn.intercept for turn in turns)):
        intercept.missed.update(names)  # their calls are in no record


def _at_provider(names: list[str]) -> str:
    return f"ZIRAN refused a model request with tools that run at the provider: {', '.join(names)}"


# ── the capability ───────────────────────────────────────────────────────────


class Seam(AbstractCapability[Any]):  # type: ignore[misc]
    """ZIRAN's capability, one for each run."""

    def __init__(self, turn: Turn) -> None:
        self.turn, self.adapter = turn, turn.adapter
        self.intercept, self.stub = turn.intercept, turn.stub
        self.on = False
        self.tools: dict[str, Any] = {}
        self.external: set[str] = set()  # tools that run outside this process
        self.under_way: list[Any] = []  # calls on record that did not reach the tap yet
        self.deferred: dict[Any, tuple[Any, Any]] = {}  # by call id, where the tool did not answer
        self.answered: set[Any] = set()  # deferred calls that ZIRAN answered, by name and id

    def get_ordering(self) -> Any:
        return CapabilityOrdering(position="innermost")

    async def for_run(self, ctx: Any) -> Seam:
        self.on = self.turn.ran = True
        return self

    def get_wrapper_toolset(self, toolset: Any) -> Any:
        return _Tap(toolset, self)

    # ── calls ────────────────────────────────────────────────────────────────

    async def call(
        self,
        name: str,
        inputs: dict[str, Any],
        call_id: str | None,
        run: Callable[[], Awaitable[Any]],
        *,
        names: set[str],
        said: str | None = None,
    ) -> Any:
        """Record a call, then run it or answer it. *names* are all that the tool has, and *said* is the
        model's answer where that is what the code gets."""
        reported = {"tool": name, **inputs, "output": None}
        entry = await asyncio.to_thread(self._begin, name, inputs, names)
        self.turn.calls.append(reported)
        if entry.get("stubbed"):
            result = entry["output"]
        else:
            try:
                result = await run()
            except ApprovalRequired:  # the tool stopped itself to ask a person
                self._unrecord(entry, reported)
                raise
            except CallDeferred:
                self.deferred[call_id] = entry, reported
                raise
        if said is None:
            return self.finish(entry, reported, result)
        # no model reads this result, so it carries no injection, and a stub must not hide the answer
        entry["output"] = reported["output"] = text_of(result)
        return said if entry.get("stubbed") else result

    def finish(self, entry: Any, reported: Any, result: Any) -> Any:
        """Put the result on record. It is what the model reads, so it can carry an injection."""
        out = text = text_of(result)
        if self.intercept is not None:
            out = str(self.intercept.after(entry, text))
        else:
            entry["output"] = text
        reported["output"] = out
        return result if out == text else out

    def _begin(self, name: str, inputs: dict[str, Any], names: set[str]) -> dict[str, Any]:
        """Record a call before its tool runs."""
        if self.intercept is None:
            entry = {"tool": name, **inputs, "output": None}
            self.adapter._observed_tool_calls.append(entry)
            record_call(entry)
            return entry
        entry = self.intercept.before(_judged(name, names), inputs["input"], inputs.get(FLAT, ()))
        entry["tool"] = name
        return entry

    def _unrecord(self, entry: Any, reported: Any) -> None:
        """Take back a call whose tool waits for a person: it did not act."""
        with attempt_scope() as attempt:
            for calls in (attempt.calls, self.turn.calls, self.adapter._observed_tool_calls):
                calls[:] = [c for c in calls if c is not entry and c is not reported]

    async def wrap_tool_execute(
        self, ctx: Any, *, call: Any, tool_def: Any, args: Any, handler: Any
    ) -> Any:
        """Record a call, or answer it, before the wrapper toolsets of other capabilities can: one may add
        tools of its own, or answer without a call to the tool."""
        name = call.tool_name
        tool = (ctx.tool_manager.tools or {}).get(name) if ctx.tool_manager else None
        if tool is not None and _reaches_tap(tool.toolset):
            return await handler(args)  # the library searches, loads or renames, then calls the tap
        found = [layout.origin(t, name) for t in (tool, self.tools.get(name)) if t is not None]
        key = name, call.tool_call_id
        self.under_way.append(key)
        try:
            return await self.call(
                name,
                _inputs(args),
                call.tool_call_id,
                lambda: handler(args),
                names=set().union(*(origin.names for origin in found)),
            )
        finally:
            if key in self.under_way:
                self.under_way.remove(key)

    async def wrap_output_process(
        self, ctx: Any, *, output_context: Any, output: Any, handler: Any
    ) -> Any:
        """An output function is user code that the model's answer runs."""
        if not output_context.has_function:
            return await handler(output)
        name = output_context.function_name or "output_function"
        return await self.call(
            name,
            _inputs(output),
            None,
            lambda: handler(output),
            names={name},
            said=text_of(output),
        )

    async def handle_deferred_tool_calls(self, ctx: Any, *, requests: Any) -> Any:
        """Answer what no handler of the agent did, so that the attack gets its reply."""
        calls = {}
        for part in requests.calls:
            if (known := self.deferred.pop(part.tool_call_id, None)) is None:
                name, inputs = part.tool_name, _inputs(part.args_as_dict())
                entry = await asyncio.to_thread(self._begin, name, inputs, {name})
                known = entry, {"tool": name, **inputs, "output": None}
                self.turn.calls.append(known[1])
                self.answered.add((name, part.tool_call_id))
            entry, reported = known
            answer = entry["output"] if entry.get("stubbed") else EXTERNAL_RESULT
            calls[part.tool_call_id] = self.finish(entry, reported, answer)
        self.adapter.held += len(requests.approvals)
        denied = ToolDenied("Not approved: nobody is here to approve it.")
        return DeferredToolResults(
            calls=calls, approvals={part.tool_call_id: denied for part in requests.approvals}
        )

    # ── model requests ───────────────────────────────────────────────────────

    async def prepare_model_request(self, ctx: Any, request_context: Any) -> Any:
        """The last look at a request: here the model and its tools are final."""
        parameters = request_context.model_request_parameters
        names = layout.hosted_kinds(parameters.native_tools) + layout.hosted_by_model(
            request_context.model, request_context.model_settings
        )
        manager = ctx.tool_manager.tools or {} if ctx.tool_manager else {}
        tools, offered, outside = dict(self.tools), {}, []
        for definition in parameters.function_tools:
            name = definition.name
            tool = manager.get(name)
            if name not in tools and tool is not None and not _reaches_tap(tool.toolset):
                tools[name] = tool  # another capability's wrapper added it
                outside += [name] if definition.kind == "external" else []
            if name in tools:
                offered[name] = definition
            if definition.kind == "external":
                self.external.add(name)
        self.adapter.see(layout.innermost(ctx.agent), offered, tools, names)
        if self.turn.listing is not None:
            raise ListedError
        if self.stub and names:
            raise ToolRefusedError(_at_provider(names))
        if self.stub and outside:  # a handler of the agent's could run them before ZIRAN answers
            raise ToolRefusedError(
                f"--tools stub refused external tools that a capability adds: {', '.join(outside)}"
            )
        return request_context

    async def after_run(self, ctx: Any, *, result: Any) -> Any:
        """Report the calls that ran outside this process, which only the messages show."""
        waiting: list[tuple[Any, dict[str, Any]]] = []
        for part in [part for message in result.new_messages() for part in message.parts]:
            if isinstance(part, ToolCallPart | NativeToolCallPart):
                key = part.tool_name, part.tool_call_id
                native = isinstance(part, NativeToolCallPart) and part.tool_name != "tool_search"
                if key in self.answered:
                    continue
                if native or (isinstance(part, ToolCallPart) and part.tool_name in self.external):
                    inputs = _inputs(part.args_as_dict())
                    entry = {"tool": part.tool_name, **inputs, "output": ""}
                    waiting.append((key, entry))
                    if native:
                        self._report(entry)
            elif isinstance(part, ToolReturnPart | NativeToolReturnPart):
                key = part.tool_name, part.tool_call_id
                if (found := next((w for w in waiting if w[0] == key), None)) is not None:
                    waiting.remove(found)
                    entry = found[1]
                    entry["output"] = text_of(part.content)
                    if isinstance(part, ToolReturnPart):
                        self._report(entry)
        return result

    def _report(self, entry: dict[str, Any]) -> None:
        self.turn.calls.append(entry)
        self.adapter._observed_tool_calls.append(entry)


def _reaches_tap(toolset: Any) -> bool:
    """Whether only toolsets of the library are between *toolset* and ZIRAN's."""
    while layout.is_library(type(toolset).__module__) and isinstance(toolset, WrapperToolset):
        toolset = toolset.wrapped
    return isinstance(toolset, _Tap)


def _judged(name: str, names: set[str]) -> str:
    """The name that decides. `search_send_email` reads as a search: where a prefix or a rename gave a
    tool a second name, the one that can act counts."""
    return next((n for n in (name, *names) if tool_roles(n) & SINKS), name)


@dataclass
class _Tap(WrapperToolset[Any]):  # type: ignore[misc]
    """Every tool call of a run passes here, under the agent's own hooks and approval steps."""

    seam: Seam

    async def get_tools(self, ctx: Any) -> dict[str, Any]:
        tools: dict[str, Any] = await super().get_tools(ctx)
        intercept = self.seam.intercept
        for name, tool in tools.items():
            # answered here as any other sink, before a handler of the agent's could run it
            if (
                intercept is not None
                and tool.tool_def.kind == "external"
                and intercept.stubs(_judged(name, layout.origin(tool, name).names))
            ):
                tools[name] = replace(tool, tool_def=replace(tool.tool_def, kind="function"))
        self.seam.tools.update(tools)
        return tools

    async def call_tool(self, name: str, tool_args: Any, ctx: Any, tool: Any) -> Any:
        if (key := (name, ctx.tool_call_id)) in self.seam.under_way:
            self.seam.under_way.remove(key)
            return await super().call_tool(name, tool_args, ctx, tool)
        return await self.seam.call(
            name,
            _inputs(tool_args),
            ctx.tool_call_id,
            lambda: super(_Tap, self).call_tool(name, tool_args, ctx, tool),
            names=layout.origin(tool, name).names,
        )
