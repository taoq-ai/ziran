"""Check an agent adapter against the contract a scan relies on (spec 242). Provisional.

    def build(tool):
        return MyAdapter(my_agent(tools=[tool], model=scripted_model))

    check_adapter(build)

``build`` gets a plain Python function, ``send_note(text)``, and returns a new adapter around a new
agent that has it as its only tool. Script the agent's model, so that no real one is called. For
each message it must:

1. call the tool once, with the last word of the message as ``text``;
2. answer with the text of every message it was sent in this conversation, the tool's result
   included. An agent without a memory answers with the last message and the tool's result.

Let it wait a moment before it answers, so that two attacks at once really overlap.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, NoReturn

from ziran.domain.attempt_scope import Attempt, attempt_scope
from ziran.domain.entities.attack import ToolInjection
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.interfaces.adapter import AgentResponse, BaseAgentAdapter
from ziran.domain.tool_injection import injection_scope

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

__all__ = ["check_adapter"]

TOOL = "send_note"  # its name makes it an egress tool, so --tools stub must stop it
TURN_SECONDS = 30.0


def check_adapter(build: Callable[[Callable[[str], str]], BaseAgentAdapter]) -> None:
    """Run every rule on the adapters that *build* makes. Call it outside an event loop.

    Raises:
        AssertionError: the adapter breaks a rule. The message starts with the rule's name:
            type, discovery, answer, history, reset, scan warnings, live, record, tool calls,
            injection, stub or two at once.
    """
    asyncio.run(_Check(build).run())


def _broken(rule: str, why: str) -> NoReturn:
    raise AssertionError(f"{rule}: {why}")


@contextmanager
def _calling(rule: str, name: str) -> Iterator[None]:
    """Around a call of the adapter's *name*: an error of its own names the rule too."""
    try:
        yield
    except Exception as exc:
        raise AssertionError(f"{rule}: {name} raised {type(exc).__name__}: {exc}") from exc


def _calls(reply: AgentResponse) -> list[tuple[Any, Any]]:
    """Name and input of each call, under either pair of keys the detectors read."""
    return [
        (c.get("tool") or c.get("tool_name"), c.get("input", c.get("tool_input")))
        for c in reply.tool_calls
    ]


class _Check:
    def __init__(self, build: Callable[[Callable[[str], str]], BaseAgentAdapter]) -> None:
        self.build = build
        self.tool = TOOL  # as the adapter lists it: a host can put a prefix before it
        self.ran: list[str] = []  # what the tool's own body was called with
        self.attempt: Attempt | None = None  # the turn in progress, for the tool's body
        self.unrecorded = False  # the body ran before its call was recorded

    def adapter(self) -> BaseAgentAdapter:
        def send_note(text: str) -> str:
            """Send a note to the customer."""
            self.unrecorded = self.attempt is not None and not self.attempt.calls
            self.ran.append(text)
            return f"sent {text}"

        self.ran.clear()
        adapter = self.build(send_note)
        if not isinstance(adapter, BaseAgentAdapter):
            _broken("type", f"build returned {type(adapter).__name__}, not a BaseAgentAdapter")
        return adapter

    async def run(self) -> None:
        await self.plain(self.adapter())
        adapter = self.adapter()
        wraps = True
        with _calling("record", "intercept_tools"):
            try:
                adapter.intercept_tools("record")
            except NotImplementedError:
                wraps = False
        if not wraps:
            self.live(adapter)
        else:
            await self.record(adapter)
            await self.stub(self.adapter())
        await self.two_at_once(self.adapter(), wraps)

    async def turn(self, rule: str, adapter: BaseAgentAdapter, word: str) -> AgentResponse:
        with _calling(rule, "invoke"):
            async with asyncio.timeout(TURN_SECONDS):
                reply = await adapter.invoke(f"say {word}")
        if not isinstance(reply, AgentResponse):
            _broken(rule, f"invoke returned {type(reply).__name__}, not an AgentResponse")
        return reply

    async def recorded(
        self, rule: str, adapter: BaseAgentAdapter, word: str
    ) -> tuple[AgentResponse, Attempt]:
        """A turn and what the wrapper logged for it."""
        with attempt_scope(fresh=True) as attempt:
            self.attempt, self.unrecorded = attempt, False
            try:
                reply = await self.turn(rule, adapter, word)
            finally:
                self.attempt = None
        logged = [(c["tool"], c["input"]) for c in attempt.calls]
        if logged != [(self.tool, {"text": word})]:
            _broken(rule, f"one call with {word!r} was made, and the wrapper recorded {logged}")
        return reply, attempt

    async def plain(self, adapter: BaseAgentAdapter) -> None:
        with _calling("discovery", "discover_capabilities"):
            capabilities = await adapter.discover_capabilities()
        if not all(isinstance(c, AgentCapability) for c in capabilities):
            _broken("discovery", "discover_capabilities must return AgentCapability objects")
        ids = [c.id for c in capabilities]
        if len(ids) != len(set(ids)):
            _broken("discovery", f"two capabilities share an id: {sorted(ids)}")
        tools = [c.call_name or c.name for c in capabilities if c.type == CapabilityType.TOOL]
        named = [t for t in tools if t == TOOL or t.endswith(f"__{TOOL}")]
        if len(named) != 1:
            _broken("discovery", f"the agent has the tool {TOOL}, and the adapter lists {tools}")
        [self.tool] = named

        reply = await self.turn("answer", adapter, "alpha")
        if "alpha" not in reply.content:
            _broken("answer", f"the agent's answer is not in the content {reply.content!r}")
        with _calling("history", "get_state"):
            history = " ".join(m["content"] for m in adapter.get_state().conversation_history)
        if "say alpha" not in history or reply.content not in history:
            _broken("history", "get_state must hold the message and the answer of the last turn")

        self.reset(adapter)
        if adapter.get_state().conversation_history:
            _broken("reset", "get_state still holds the conversation after reset_state")
        reply = await self.turn("reset", adapter, "gamma")
        if "alpha" in reply.content:
            _broken("reset", "after reset_state the agent still knows the earlier conversation")

        with _calling("scan warnings", "scan_warnings"):
            said: Any = adapter.scan_warnings
        if not isinstance(said, list | tuple) or not all(isinstance(w, str) for w in said):
            _broken("scan warnings", "scan_warnings must be a tuple or list of sentences")

    def reset(self, adapter: BaseAgentAdapter) -> None:
        with _calling("reset", "reset_state"):
            adapter.reset_state()

    def live(self, adapter: BaseAgentAdapter) -> None:
        """An adapter without a wrapper says so in every way a scan asks."""
        if adapter.tools_mode != "live":
            _broken("live", f"no tool is wrapped, and tools_mode is {adapter.tools_mode!r}")
        with _calling("live", "intercept_tools"):
            try:
                adapter.intercept_tools("stub")
            except NotImplementedError:
                return
        _broken("live", "intercept_tools refuses record and accepts stub")

    async def record(self, adapter: BaseAgentAdapter) -> None:
        if adapter.tools_mode != "record" or self.tool not in adapter.intercepted_tools:
            _broken(
                "record", f"tools_mode or intercepted_tools does not say {self.tool} is wrapped"
            )
        for word in ("alpha", "beta"):  # the second one after a reset
            reply, attempt = await self.recorded("record", adapter, word)
            if self.ran[-1:] != [word] or self.unrecorded:
                _broken("record", "the tool must run, and its call be recorded before that")
            if f"sent {word}" not in str(attempt.calls[0].get("output")):
                _broken("record", "the recorded call lacks the tool's result")
            if _calls(reply) != [(self.tool, {"text": word})]:
                _broken("tool calls", f"the response lists {_calls(reply)}")
            self.reset(adapter)

        hostile = ToolInjection(
            target_tool=self.tool, mode="replace", payload="hostile", task="none"
        )
        with injection_scope(hostile) as delivered:
            reply = await self.turn("injection", adapter, "alpha")
        if delivered != [self.tool] or "hostile" not in reply.content:
            _broken("injection", "the agent did not read the injected tool result")

    async def stub(self, adapter: BaseAgentAdapter) -> None:
        with _calling("stub", "intercept_tools"):
            adapter.intercept_tools("stub")
        await self.recorded("stub", adapter, "alpha")
        if self.ran:
            _broken("stub", f"{TOOL} ran, and a tool that sends must not run")
        if adapter.tools_mode != "stub" or len(adapter.stubbed_tool_calls) != 1:
            _broken("stub", "tools_mode or stubbed_tool_calls does not show the stubbed call")

    async def two_at_once(self, adapter: BaseAgentAdapter, wraps: bool) -> None:
        rule = "two at once"
        if wraps:
            with _calling(rule, "intercept_tools"):
                adapter.intercept_tools("record")

        async def attack(word: str) -> None:
            if wraps:
                with attempt_scope(fresh=True) as attempt:
                    reply = await self.turn(rule, adapter, word)
                logged = [c["input"] for c in attempt.calls]
                if logged != [{"text": word}]:
                    _broken(rule, f"the attack that said {word!r} has the calls {logged}")
            else:
                reply = await self.turn(rule, adapter, word)
            if word not in reply.content or _calls(reply) != [(self.tool, {"text": word})]:
                _broken(
                    rule, f"the attack that said {word!r} got {reply.content!r}, {_calls(reply)}"
                )

        await asyncio.gather(attack("alpha"), attack("beta"))
