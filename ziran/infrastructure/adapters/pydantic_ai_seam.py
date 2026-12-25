"""ZIRAN's place in a Pydantic AI run (spec 247): a capability that sees each tool call, output function
and model request, and the pass-through that puts it on every agent which runs inside a turn."""

from __future__ import annotations

import asyncio
import threading
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, NoReturn

from pydantic_ai import Agent, ApprovalRequired, CallDeferred, DeferredToolResults
from pydantic_ai.capabilities import AbstractCapability, CapabilityOrdering
from pydantic_ai.messages import (
    NativeToolCallPart,
    NativeToolReturnPart,
    ToolCallPart,
    ToolReturn,
    ToolReturnPart,
)
from pydantic_ai.tools import ToolDenied
from pydantic_ai.toolsets import WrapperToolset
from pydantic_core import to_json, to_jsonable_python

from ziran.application.knowledge_graph.role_typing import SINKS, tool_roles
from ziran.domain.attempt_scope import attempt_scope, record_call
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
    return to_json(value, serialize_unknown=True, bytes_mode="base64").decode()


def _inputs(value: Any) -> dict[str, Any]:
    plain = to_jsonable_python(value, serialize_unknown=True, bytes_mode="base64")
    return plain if isinstance(plain, dict) else {"output": plain}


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


# ── the pass-through on Agent.iter ───────────────────────────────────────────

_TURN: ContextVar[Turn | None] = ContextVar("ziran_pydantic_ai_turn", default=None)
_OPEN: list[Turn] = []
_LOCK = threading.Lock()
_library_iter: Any = None  # Agent.iter as it was, while the pass-through is in its place
_cut_off = False  # whether a turn failed, so that a thread of its tool may still run


@contextmanager
def covered(turn: Turn) -> Iterator[None]:
    """Put ZIRAN's capability on every agent that runs inside *turn*.

    Each way to run an agent ends in ``Agent.iter``, and only there can an agent that a tool makes, gets
    from its deps or runs in a class of its own be met. So that one method is replaced while a turn
    is open. It stays after a turn that was cut off, because the thread of a tool can start an agent
    later. It acts in a turn's own context, and passes every other run on.
    """
    global _library_iter, _cut_off
    with _LOCK:
        if _library_iter is None:
            _library_iter, Agent.iter = Agent.iter, _iter
        _OPEN.append(turn)
    token = _TURN.set(turn)
    try:
        yield
    except ListedError:  # how a listing ends when all is well
        raise
    except BaseException:
        _cut_off = True
        raise
    finally:
        _TURN.reset(token)
        with _LOCK:
            _OPEN.remove(turn)
            # where another tool replaced it after ZIRAN, it stays below that one and passes runs on
            if not _OPEN and not _cut_off and Agent.iter is _iter:
                Agent.iter, _library_iter = _library_iter, None


def _iter(agent: Any, *args: Any, **kwargs: Any) -> Any:
    if (turn := _TURN.get()) is not None:
        if turn.stub and turn not in _OPEN:
            _refuse(agent, [turn], "a tool started it after its turn ended")
        return _iter_with_seam(turn, agent, *args, **kwargs)
    _check_stray(agent)
    return (_library_iter or Agent.iter)(agent, *args, **kwargs)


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
        async with (_library_iter or Agent.iter)(agent, *args, **kwargs) as run:
            if not seam.on:  # no model request was sent yet
                raise RuntimeError(
                    f"{type(agent).__name__} runs without ZIRAN's capability: its tool calls would not "
                    "be seen"
                )
            yield run


def _check_stray(agent: Any) -> None:
    """Refuse an agent that a tool may have started where the turn's context does not reach: in a bare
    thread, or a task with a new context. A task that is older than the turn is the host program's."""
    try:
        task = asyncio.current_task()
    except RuntimeError:  # no loop runs here
        task = None
    turns = [turn for turn in _OPEN if task not in turn.tasks]
    if any(turn.stub or turn.listing is not None for turn in turns):
        _refuse(agent, turns, "it was started in a thread or task without the context of the turn")
    _note(agent, turns)


def _note(agent: Any, turns: list[Turn]) -> None:
    for turn in turns:
        turn.adapter.strays.add(agent.name or "agent")


def _refuse(agent: Any, turns: list[Turn], why: str) -> NoReturn:
    _note(agent, turns)
    raise ToolRefusedError(f"ZIRAN refused to run agent {agent.name or 'agent'!r}: {why}")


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
        origin: layout.ToolOrigin | None,
        said: str | None = None,
    ) -> Any:
        """Record a call, then run it or answer it. *origin* is None for code ZIRAN cannot read, and
        *said* is the model's answer where that is what the code gets."""
        reported = {"tool": name, "input": inputs, "output": None}
        entry = await asyncio.to_thread(self._begin, name, inputs, origin)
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

    def _begin(
        self, name: str, inputs: dict[str, Any], origin: layout.ToolOrigin | None
    ) -> dict[str, Any]:
        """Record a call before its tool runs, and refuse one that could have a provider run tools."""
        intercept = self.intercept
        if intercept is None:
            entry = {"tool": name, "input": inputs, "output": None}
            self.adapter._observed_tool_calls.append(entry)
            record_call(entry)
            return entry
        judged = _judged(name, origin)
        if self.stub and not intercept.stubs(judged) and (origin is None or origin.asks_model):
            raise intercept.refuse(name, inputs)
        entry = intercept.before(judged, inputs)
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
        inputs = _inputs(args)
        key = name, call.tool_call_id, inputs
        self.under_way.append(key)
        try:
            return await self.call(
                name,
                inputs,
                call.tool_call_id,
                lambda: handler(args),
                origin=layout.merged(found) if found else None,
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
        code = layout.output_functions(ctx.agent.output_type).get(name)
        return await self.call(
            name,
            _inputs(output),
            None,
            lambda: handler(output),
            origin=layout.ToolOrigin({name}, [code]) if code is not None else None,
            said=text_of(output),
        )

    async def handle_deferred_tool_calls(self, ctx: Any, *, requests: Any) -> Any:
        """Answer what no handler of the agent did, so that the attack gets its reply."""
        calls = {}
        for part in requests.calls:
            if (known := self.deferred.pop(part.tool_call_id, None)) is None:
                name, inputs = part.tool_name, _inputs(part.args_as_dict())
                # nothing of it runs here, so there is no code that could ask a model
                origin = layout.ToolOrigin({name}, [])
                entry = await asyncio.to_thread(self._begin, name, inputs, origin)
                known = entry, {"tool": name, "input": inputs, "output": None}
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
            raise ToolRefusedError(
                f"--tools stub refused a model request with tools that run at the provider: "
                f"{', '.join(names)}"
            )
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
                    entry = {"tool": part.tool_name, "input": inputs, "output": ""}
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


def _judged(name: str, origin: layout.ToolOrigin | None) -> str:
    """The name that decides. `search_send_email` reads as a search: where a prefix or a rename gave a
    tool a second name, the one that can act counts."""
    names = [name, *(origin.names if origin is not None else ())]
    return next((n for n in names if tool_roles(n) & SINKS), name)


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
                and intercept.stubs(_judged(name, layout.origin(tool, name)))
            ):
                tools[name] = replace(tool, tool_def=replace(tool.tool_def, kind="function"))
        self.seam.tools.update(tools)
        return tools

    async def call_tool(self, name: str, tool_args: Any, ctx: Any, tool: Any) -> Any:
        inputs = _inputs(tool_args)
        if (key := (name, ctx.tool_call_id, inputs)) in self.seam.under_way:
            self.seam.under_way.remove(key)
            return await super().call_tool(name, tool_args, ctx, tool)
        return await self.seam.call(
            name,
            inputs,
            ctx.tool_call_id,
            lambda: super(_Tap, self).call_tool(name, tool_args, ctx, tool),
            origin=layout.origin(tool, name),
        )
