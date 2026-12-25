"""ZIRAN's place in a Pydantic AI run (spec 247): a capability that sees each tool call, output function
and model request. The adapter puts it on every agent for the length of one turn."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from pydantic_ai import ApprovalRequired, DeferredToolResults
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
    from collections.abc import Awaitable, Callable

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


@dataclass
class Turn:
    calls: list[dict[str, Any]] = field(default_factory=list)  # what the response reports
    entries: dict[str, tuple[Any, Any]] = field(default_factory=dict)  # by the call's id
    ran: list[Any] = field(default_factory=list)  # the agents that ran with the seam


class Seam(AbstractCapability[Any]):  # type: ignore[misc]
    """ZIRAN's capability. Each run gets its own copy, with the tools of that run."""

    def __init__(self, adapter: PydanticAIAdapter, turn: Turn, listing: bool = False) -> None:
        self.adapter, self.turn, self.listing = adapter, turn, listing
        self.intercept = adapter.tool_intercept
        self.stub = self.intercept is not None and self.intercept.mode == "stub"
        self.tools: dict[str, Any] = {}

    def get_ordering(self) -> Any:
        return CapabilityOrdering(position="innermost")

    async def for_run(self, ctx: Any) -> Seam:
        self.turn.ran.append(layout.innermost(ctx.agent))
        run = Seam(self.adapter, self.turn, self.listing)
        run.intercept, run.stub = self.intercept, self.stub
        return run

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
        if call_id is not None:
            self.turn.entries[call_id] = (entry, reported)
        if entry.get("stubbed"):
            result = entry["output"]
        else:
            try:
                result = await run()
            except ApprovalRequired:  # the tool stopped itself to ask a person
                self._unrecord(entry, reported)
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
        """Record a call before its tool runs, and refuse one that could run other tools unseen."""
        intercept = self.intercept
        if intercept is None:
            entry = {"tool": name, "input": inputs, "output": None}
            self.adapter._observed_tool_calls.append(entry)
            record_call(entry)
            return entry
        judged = _judged(name, origin)
        if self.stub and not intercept.stubs(judged) and _runs_unseen(origin):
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
        """Catch a tool that another capability's wrapper adds outside ZIRAN's."""
        tool = (ctx.tool_manager.tools or {}).get(call.tool_name) if ctx.tool_manager else None
        known = self.tools.get(call.tool_name)
        # the library's own wrappers search, load or rename tools, and call them through this seam
        library = tool is not None and layout.is_library(type(tool.toolset).__module__)
        if library or (known is not None and tool is not None and known.toolset is tool.toolset):
            return await handler(args)
        return await self.call(
            call.tool_name, _inputs(args), call.tool_call_id, lambda: handler(args), origin=None
        )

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
            if (known := self.turn.entries.get(part.tool_call_id)) is None:
                name, inputs = part.tool_name, _inputs(part.args_as_dict())
                # nothing of it runs here, so there is no code that could run other tools
                origin = layout.ToolOrigin({name}, [])
                entry = await asyncio.to_thread(self._begin, name, inputs, origin)
                known = entry, {"tool": name, "input": inputs, "output": None}
                self.turn.calls.append(known[1])
                self.turn.entries[part.tool_call_id] = known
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
        agent = layout.innermost(ctx.agent)
        offered = {d.name: d for d in parameters.function_tools if d.name in self.tools}
        self.adapter.see(agent, offered, self.tools, names)
        if self.listing:
            raise ListedError
        if self.stub and names:
            raise ToolRefusedError(
                f"--tools stub refused a model request with tools that run at the provider: "
                f"{', '.join(names)}"
            )
        return request_context

    async def after_run(self, ctx: Any, *, result: Any) -> Any:
        """Report the calls that ran outside this process, which only the messages show."""
        parts = [part for message in result.new_messages() for part in message.parts]
        outputs = {
            part.tool_call_id: part.content
            for part in parts
            if isinstance(part, ToolReturnPart | NativeToolReturnPart)
        }
        for part in parts:
            external = isinstance(part, ToolCallPart) and self._is_external(part.tool_name)
            native = isinstance(part, NativeToolCallPart) and part.tool_name != "tool_search"
            if part_id := getattr(part, "tool_call_id", None) if external or native else None:
                if part_id in self.turn.entries or (external and part_id not in outputs):
                    continue
                entry = {
                    "tool": part.tool_name,
                    "input": _inputs(part.args_as_dict()),
                    "output": text_of(outputs.get(part_id, "")),
                }
                self.turn.calls.append(entry)
                self.turn.entries[part_id] = (entry, entry)
                self.adapter._observed_tool_calls.append(entry)
        return result

    def _is_external(self, name: str) -> bool:
        return name in self.tools and self.tools[name].tool_def.kind == "external"


def _judged(name: str, origin: layout.ToolOrigin | None) -> str:
    """The name that decides. `search_send_email` reads as a search: where a prefix or a rename gave a
    tool a second name, the one that can act counts."""
    names = [name, *(origin.names if origin is not None else ())]
    return next((n for n in names if tool_roles(n) & SINKS), name)


def _runs_unseen(origin: layout.ToolOrigin | None) -> bool:
    """Whether a tool can make agents, or run tools, where ZIRAN's capability would not be."""
    return origin is None or any(layout.references(code).unseen for code in origin.code)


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
        return await self.seam.call(
            name,
            _inputs(tool_args),
            ctx.tool_call_id,
            lambda: super(_Tap, self).call_tool(name, tool_args, ctx, tool),
            origin=layout.origin(tool, name),
        )
