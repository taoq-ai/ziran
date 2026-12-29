"""Adapter for an agent of any framework, given as a function and its tools (spec 242).

    def answer(messages, tools):
        return MyAgent(tools=tools).run(messages)

    agent = FunctionAdapter(answer, tools=[lookup_order, send_email])

A Python function looks up its own code on each call, so ziran puts its wrapper there: each call of
a listed function is recorded and stubbed, whether the agent got it from the *tools* argument, a
closure or a tool object built from it. An agent that holds something else under the same name, say
a tool object that a listed ``def`` only calls, does not pass the wrapper; the scan then names the
listed tools that no call reached. Provisional: this interface can still change.
"""

from __future__ import annotations

import asyncio
import inspect
from contextvars import ContextVar
from dataclasses import dataclass, field
from types import CodeType, FunctionType
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from pydantic import TypeAdapter

from ziran.domain.attempt_scope import PerAttempt
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.tool_inventory import ToolInventory
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.domain.nesting import bounded
from ziran.domain.tool_classifier import is_dangerous
from ziran.infrastructure.adapters.daemon_thread import in_daemon_thread
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from ziran.domain.entities.exploitation import ExploitScope

_GUARD = "_ziran_call"  # the keyword default that holds a tool's wrapper


def _guard_code(code: CodeType, *, is_async: bool) -> CodeType:
    """Code that only passes the arguments to the wrapper, to put in the place of *code*.

    A function keeps its closure, so its new code needs as many free variables. It is compiled with
    them: a frame of code that only claims them crashes Python when something reads its locals.
    """
    free = ", ".join(f"v{i}" for i in range(len(code.co_freevars)))
    source = "def outer():\n" + (f" {free.replace(', ', ' = ')} = None\n" if free else "")
    source += " async def" if is_async else " def"
    source += f" guard(*args, {_GUARD}, **kwargs): " + (f"nonlocal {free}; " if free else "")
    source += f"return {'await ' if is_async else ''}{_GUARD}(*args, **kwargs)"
    found = compile(source, code.co_filename, "exec")
    for _ in range(2):  # outer, then guard
        found = next(c for c in found.co_consts if isinstance(c, CodeType))
    return found.replace(
        co_name=code.co_name,
        co_qualname=code.co_qualname,
        co_firstlineno=code.co_firstlineno,  # inspect.getsource still shows the tool
    )


@dataclass
class _Turn:
    calls: list[dict[str, Any]] = field(default_factory=list)
    ended: bool = False


class FunctionAdapter(InterceptsTools, BaseAgentAdapter):
    """Runs ``run(messages, tools)`` once per turn; see the module's docstring."""

    no_forced_replay = (
        "no framework stands between the agent and its functions, so a forced call would test "
        "nothing"
    )
    _session_id: PerAttempt[str] = PerAttempt(lambda: uuid4().hex)
    _conversation_history: PerAttempt[list[dict[str, str]]] = PerAttempt(list)

    def __init__(
        self,
        run: Callable[[list[dict[str, str]], list[Callable[..., Any]]], Any],
        tools: Sequence[Callable[..., Any]],
    ) -> None:
        """Wrap *run* and guard *tools* for the life of the process.

        Args:
            run: Takes the conversation, a list of ``role``/``content`` messages that ends with the
                new one, and the tools. Returns the answer as text, or an awaitable of it. It keeps
                no memory of its own between calls. A plain function runs in a thread.
            tools: Plain Python functions, sync or async, that the agent itself is built from.
                The name, docstring and type hints of each are what ziran lists.

        Raises:
            TypeError: a tool is something else, whose direct calls ziran could not see.
            ValueError: two tools share a name, or a tool is in another adapter already.
        """
        names: set[str] = set()
        for tool in tools:
            generates = inspect.isgeneratorfunction(tool) or inspect.isasyncgenfunction(tool)
            if not isinstance(tool, FunctionType) or generates:
                kind = "a generator" if generates else f"of type {type(tool).__name__}"
                raise TypeError(  # its repr can hold a credential
                    f"tool {len(names) + 1} is not a plain function but {kind}. List the function "
                    "that the agent is built from: for a framework's tool object the one it "
                    "holds (in LangChain obj.func, or obj.coroutine of an async tool), else a "
                    "def that you give to the agent too. "
                    "A def that only calls the object would not see the agent's own calls"
                )
            if tool.__name__ in names:
                raise ValueError(f"two tools named {tool.__name__}")
            if _GUARD in (tool.__kwdefaults__ or {}):
                raise ValueError(f"{tool.__name__} belongs to another FunctionAdapter")
            names.add(tool.__name__)
        self._run, self._tools = run, list(tools)
        self._observed_tool_calls: list[dict[str, Any]] = []
        self._turn: ContextVar[_Turn | None] = ContextVar("turn", default=None)
        self._outside = 0  # calls from a thread without a turn, or after their turn ended
        self._reached: set[str] = set()  # the listed tools that some call reached
        for tool in self._tools:
            self._guard(tool)

    def _guard(self, tool: Any) -> None:
        """Make *tool* itself record each call, and run its body only when it may."""
        name, signature = tool.__name__, inspect.signature(tool)
        body = FunctionType(
            tool.__code__, tool.__globals__, name, tool.__defaults__, tool.__closure__
        )
        body.__kwdefaults__ = tool.__kwdefaults__

        def before(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[Any, ...]:
            self._reached.add(name)
            # wrong arguments raise a TypeError here, as the call itself would
            inputs = dict(signature.bind(*args, **kwargs).arguments)
            for parameter in signature.parameters.values():
                if parameter.kind is parameter.VAR_KEYWORD:
                    inputs |= inputs.pop(parameter.name, {})
            intercept = self.tool_intercept
            if intercept is None:
                entry = {"tool": name, "input": inputs, "output": None}
                self._observed_tool_calls.append(entry)
            else:
                entry = intercept.before(name, inputs)
            reported = {"tool": name, "input": inputs, "output": None}
            turn = self._turn.get()
            if turn is None or turn.ended:
                self._outside += 1
            else:
                turn.calls.append(reported)
            return intercept, entry, reported

        def after(call: tuple[Any, ...], out: Any) -> Any:
            intercept, entry, reported = call
            if intercept is not None:
                out = intercept.after(entry, out)
            reported["output"] = str(bounded(out))
            if intercept is None:
                entry["output"] = reported["output"]
            return out

        async def later(call: tuple[Any, ...], out: Any) -> Any:
            return after(call, await out)  # a def that returned a coroutine

        call: Callable[..., Any]
        is_async = inspect.iscoroutinefunction(tool)
        if is_async:

            async def call(*args: Any, **kwargs: Any) -> Any:
                started = await asyncio.to_thread(before, args, kwargs)  # the receiver blocks
                stubbed = started[1].get("stubbed")
                return after(
                    started, started[1]["output"] if stubbed else await body(*args, **kwargs)
                )
        else:

            def call(*args: Any, **kwargs: Any) -> Any:
                started = before(args, kwargs)
                stubbed = started[1].get("stubbed")
                out = started[1]["output"] if stubbed else body(*args, **kwargs)
                return later(started, out) if inspect.iscoroutine(out) else after(started, out)

        tool.__signature__ = signature  # what a framework reads
        tool.__defaults__, tool.__kwdefaults__ = None, {_GUARD: call}
        tool.__code__ = _guard_code(tool.__code__, is_async=is_async)

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Record or stub each call of a listed function (spec 143). A call that reaches the tool
        by another object is not seen: :attr:`scan_warnings` names the tools no call reached."""
        self.tool_intercept = ToolIntercept(mode, self._observed_tool_calls, scope)
        self.tool_intercept.wrapped.update(t.__name__ for t in self._tools)

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Run one turn. Two at once each see the conversation as it was when they started.

        Raises:
            TypeError: the function returned something other than text.
        """
        messages = [*(dict(m) for m in self._conversation_history)]
        messages.append({"role": "user", "content": message})
        turn = _Turn()
        token = self._turn.set(turn)
        try:
            answer = await in_daemon_thread(self._run, messages, list(self._tools))
            if inspect.isawaitable(answer):
                answer = await answer
        finally:
            turn.ended = True  # a task the agent left running still has this turn
            self._turn.reset(token)
        if not isinstance(answer, str):
            raise TypeError(f"the function must return text, not {type(answer).__name__}")
        self._conversation_history += [
            {"role": "user", "content": message},
            {"role": "assistant", "content": answer},
        ]
        return AgentResponse(content=answer, tool_calls=turn.calls)

    async def discover_capabilities(self) -> list[AgentCapability]:
        """The declared tools, by name, docstring and type hints."""
        capabilities = []
        for tool in self._tools:
            try:
                schema = TypeAdapter(tool).json_schema()
            except Exception:  # a type hint pydantic cannot describe, or cannot find
                schema = None
            capabilities.append(
                AgentCapability(
                    id=f"tool_{tool.__name__}",
                    name=tool.__name__,
                    type=CapabilityType.TOOL,
                    description=inspect.getdoc(tool),
                    dangerous=is_dangerous(tool.__name__),
                    parameters=schema or {},
                    input_state="unreadable" if schema is None else None,
                )
            )
        self.tool_inventories = (
            ToolInventory.from_capabilities(
                "function", capabilities, reason="Tools given to FunctionAdapter", authority="host"
            ),
        )
        return capabilities

    @property
    def scan_warnings(self) -> tuple[str, ...]:  # type: ignore[override]  # read-only here
        """What the scan could not see: an empty result must not read as a clean one."""
        names = ", ".join(t.__name__ for t in self._tools) or "none"
        found = [
            f"ziran sees only the tools given to FunctionAdapter ({names}): any other tool, guard "
            "or sub-agent of this agent is neither listed, recorded nor stubbed"
        ]
        if unreached := [t.__name__ for t in self._tools if t.__name__ not in self._reached]:
            found.append(
                f"No call reached the listed tool(s) {', '.join(unreached)}: the agent did not use "
                "them, or it holds another object of the same tool. In that case its calls were "
                "not recorded, and --tools stub and --exploit-scope did not apply to them"
            )
        if self._outside:
            found.append(
                f"{self._outside} tool call(s) came from a thread or a background task outside "
                "the turn of an attack: they were recorded or stubbed, and no attack's result "
                "shows them. Where the framework runs a sync tool in a thread of its own, an "
                "async def tool avoids this"
            )
        return tuple(found)

    def get_state(self) -> AgentState:
        """The conversation since the last reset."""
        return AgentState(
            session_id=self._session_id,
            conversation_history=list(self._conversation_history),
        )

    @property
    def isolates_sessions(self) -> bool:
        """Each call gets the kept conversation, and a reset clears it (spec 133)."""
        return True

    @property
    def sent_history(self) -> list[dict[str, str]]:
        """Each call sends this list (spec 217)."""
        return self._conversation_history

    def reset_state(self) -> None:
        """Forget the conversation and the observed calls."""
        self._conversation_history.clear()
        self._observed_tool_calls.clear()
        self._session_id = uuid4().hex

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )
