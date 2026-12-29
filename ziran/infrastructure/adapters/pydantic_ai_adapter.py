"""Pydantic AI adapter (spec 247).

Runs a ``pydantic_ai.Agent`` in process. While a turn runs, every agent that runs inside it gets one
capability of ZIRAN's, and no agent is changed. It records each tool call, answers it under
``--tools stub`` and rewrites its result under an injection; it does the same for output functions and
stops tools that the provider would run.

Requires the ``pydantic-ai`` extra::

    uv sync --extra pydantic-ai
"""

from __future__ import annotations

import asyncio
import inspect
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from ziran.domain.attempt_scope import PerAttempt
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.domain.tool_classifier import is_dangerous
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept
from ziran.infrastructure.logging.logger import get_logger

try:
    from pydantic_ai import Agent
    from pydantic_ai.models.test import TestModel

    from ziran.infrastructure.adapters import pydantic_ai_layout as layout
    from ziran.infrastructure.adapters.pydantic_ai_seam import (
        ListedError,
        Turn,
        check_library,
        covered,
        text_of,
    )
except ImportError as e:
    raise ImportError(
        "pydantic-ai-slim 2.73 or later is required for PydanticAIAdapter. "
        "Install it with: uv sync --extra pydantic-ai"
    ) from e

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ziran.domain.entities.exploitation import ExploitScope
    from ziran.domain.entities.multi_agent import MultiAgentTopology

logger = get_logger(__name__)

HOSTED = "Runs at the model provider, not in this process: ZIRAN cannot record or stub it"
LIST_SECONDS = 30.0


@dataclass
class _Seen:
    """What the scan learned about one agent's tools."""

    records: dict[str, tuple[AgentCapability, ToolRecord]] = field(default_factory=dict)
    failed: str = ""  # the type of the error that kept its tools from being listed


class PydanticAIAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for a Pydantic AI ``Agent`` run in process."""

    no_forced_replay = "the hooks that keep a tool from running work only in a run with the model"
    _messages: PerAttempt[list[Any]] = PerAttempt(list)
    _conversation_history: PerAttempt[list[dict[str, str]]] = PerAttempt(list)
    _session_id: PerAttempt[str] = PerAttempt(lambda: uuid4().hex)
    _made_deps: PerAttempt[tuple[list[Any], asyncio.Lock]] = PerAttempt(
        lambda: ([], asyncio.Lock()), common=True
    )

    def __init__(self, agent: Any, deps: Any = None) -> None:
        """Wrap *agent*. It stays as it is: ZIRAN's capability is on it only while a turn runs.

        Args:
            agent: A ``pydantic_ai.Agent``, or a ``WrapperAgent`` around one.
            deps: The ``deps`` of each run. A function or class is called once for all attacks, as
                nothing says how to close what it opens, and again after each ``reset_state``.

        Raises:
            TypeError: *agent* is something else.
            RuntimeError: This version of Pydantic AI lacks a function that ZIRAN needs.
        """
        if not isinstance(layout.innermost(agent), Agent):
            raise TypeError(
                f"PydanticAIAdapter expects a pydantic_ai Agent, got {type(agent).__name__}"
            )
        check_library()
        self.agent = agent
        self._deps = deps
        self._makes_deps = inspect.isroutine(deps) or isinstance(deps, type)
        self._layout = layout.Layout(agent)
        self._seen: dict[int, _Seen] = {key: _Seen() for key in self._layout.nodes}
        self._late: dict[str, Any] = {}  # agents that only a run showed, one for each name
        self.strays: set[str] = set()  # agents that ran where ZIRAN could not see their tools
        self.direct: set[str] = set()  # tools that a request without an agent offered
        self.held = 0  # calls that waited for a person
        self._observed_tool_calls: list[dict[str, Any]] = []
        self._start_conversation()

    def _start_conversation(self) -> None:
        # new lists, so that a turn which still runs adds to the conversation it belongs to
        self._messages, self._conversation_history = [], []
        self._session_id = uuid4().hex
        self._made_deps = [], asyncio.Lock()

    async def _run_deps(self) -> Any:
        """The deps since the last reset, made once, also when two turns start at once. Where that
        fails or takes too long, only the turn that made them does, and the next one tries again."""
        if not self._makes_deps:
            return self._deps
        made, lock = self._made_deps
        async with lock:
            if not made:
                value = self._deps()
                made.append(await value if inspect.isawaitable(value) else value)
        return made[0]

    # ── runs ─────────────────────────────────────────────────────────────────

    async def _run(self, agent: Any, message: str, turn: Turn, **kwargs: Any) -> Any:
        """Run *agent* with ZIRAN's capability on it and on every agent that runs inside the turn."""
        with covered(turn):
            given = {"deps": await self._run_deps(), "infer_name": False, **kwargs}
            result = await agent.run(message, **given)
        if not turn.ran:
            raise RuntimeError(
                f"{type(agent).__name__} ran without ZIRAN's capability: its tool calls were not seen"
            )
        return result

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Run one turn. Two at once each see the conversation as it was when they started, and a turn
        that fails or is cancelled leaves nothing in it.

        Extra ``kwargs`` go to ``Agent.run``.
        """
        messages, history = self._messages, self._conversation_history
        turn = Turn(self)
        given = {"message_history": messages, **kwargs}
        result = await self._run(self.agent, message, turn, **given)
        content = text_of(result.output)
        messages += result.new_messages()
        history += [
            {"role": "user", "content": message},
            {"role": "assistant", "content": content},
        ]
        usage = result.usage
        return AgentResponse(
            content=content,
            tool_calls=list(turn.calls),
            metadata={"framework": layout.FRAMEWORK},
            prompt_tokens=usage.input_tokens,
            completion_tokens=usage.output_tokens,
            total_tokens=usage.total_tokens,
        )

    def get_state(self) -> AgentState:
        """The conversation since the last reset."""
        return AgentState(
            session_id=self._session_id, conversation_history=list(self._conversation_history)
        )

    @property
    def isolates_sessions(self) -> bool:
        """ZIRAN holds the conversation, and an agent holds none (spec 133). One ``deps`` object for all
        conversations can carry state from one to the next, and so can a capability that is not the
        library's, as a memory is."""
        return (self._deps is None or self._makes_deps) and all(
            layout.is_library(type(capability).__module__)
            for node in self._layout.nodes.values()
            for capability in layout.capabilities_of(node.agent)
        )

    @property
    def shares_memory(self) -> bool:
        """All attacks get the same ``deps``."""
        return self._deps is not None

    def reset_state(self) -> None:
        """Start a new conversation with new deps: in an attack its own, else those of all."""
        self._start_conversation()
        self._observed_tool_calls.clear()

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )

    # ── what a scan can and cannot see ───────────────────────────────────────

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Record or stub every tool call of the agent and of the agents its tools call (spec 143).

        Raises:
            ValueError: under ``stub``, a tool that the model provider runs.
        """
        intercept = ToolIntercept(mode, self._observed_tool_calls, scope)
        if mode == "stub" and (hosted := self._at_provider()):
            raise ValueError(f"--tools stub cannot stub every tool. {' '.join(hosted)}")
        for node in self._layout.nodes.values():
            intercept.wrapped.update(layout.function_tools(node.agent))
        self.tool_intercept = intercept
        self._name_wrapped()

    def _at_provider(self) -> list[str]:
        """The tools that run at the model provider, a sentence for each agent."""
        found = []
        for node in self._layout.nodes.values():
            records = self._seen[id(node.agent)].records.values()
            seen = [tool.name for tool, record in records if record.source == "declared"]
            if names := list(dict.fromkeys([*layout.hosted(node.agent), *seen])):
                found.append(
                    f"Agent {node.name!r} has tools that run at the model provider, where ZIRAN "
                    f"cannot stub them: {', '.join(names)}."
                )
        return found

    @property
    def scan_warnings(self) -> tuple[str, ...]:  # type: ignore[override]  # read-only here
        """What the scan could not see."""
        found = self._at_provider()
        for node in self._layout.nodes.values():
            seen = self._seen[id(node.agent)]
            if seen.failed:
                found.append(
                    f"The tools of agent {node.name!r} could not be listed ({seen.failed}): only its "
                    "own function tools are in the inventory."
                )
        if self.direct:
            found.append(
                "A model was asked without an agent (pydantic_ai.direct), with tools that run at the "
                f"provider or can act: {', '.join(sorted(self.direct))}. ZIRAN cannot record their calls. "
                "Under --tools stub it refuses the request."
            )
        if self.strays:
            found.append(
                f"Started in a thread or task where ZIRAN cannot see the tools, or after its turn: agent "
                f"{', '.join(map(repr, sorted(self.strays)))}. The attack that caused its tool calls does "
                "not have them on record. Under --tools stub it does not run."
            )
        declared = layout.innermost(self.agent).deps_type
        if self._deps is None and declared not in (type(None), object):
            found.append(
                f"The agent declares deps of type {getattr(declared, '__name__', 'unknown')}, and the "
                "agent file has no `deps`: its tools and instructions got None."
            )
        if self.held:
            found.append(
                f"{self.held} tool call(s) waited for a person. ZIRAN does not approve or answer, so "
                "what would follow was not tested."
            )
        return tuple(found)

    # ── discovery ────────────────────────────────────────────────────────────

    def see(self, agent: Any, offered: dict[str, Any], tools: Any, hosted: list[str]) -> None:
        """Keep the tools of one step. A later step can offer others, and a tool can run an agent that no
        code names, such as one in the deps."""
        if id(agent) not in self._seen:
            # deps or a tool can make the same agent anew for each conversation
            if (name := agent.name or "agent") not in self._late:
                known = set(self._layout.nodes)
                self._layout.add(agent)
                for key, node in self._layout.nodes.items():
                    if key not in known:
                        self._late.setdefault(node.name, node.agent)
                self._seen = {key: self._seen.get(key, _Seen()) for key in self._layout.nodes}
            agent = self._late[name]
        seen = self._seen[id(agent)]
        records = seen.records
        for name, tool in {**tools, **offered}.items():
            definition = getattr(tool, "tool_def", tool)
            if name not in records:
                origin = layout.origin(tools[name], name)
                source = "mcp_tools_list" if origin.from_server else "adapter"
                records[name] = _capability(name, definition, source, origin.names)
        for name in hosted:
            records.setdefault(name, _capability(name, None, "declared"))
        self._name_wrapped()

    def _name_wrapped(self) -> None:
        """The tools whose result can carry an injection: all but hosted ones and output functions."""
        if self.tool_intercept is not None:
            self.tool_intercept.wrapped.update(
                capability.name
                for seen in self._seen.values()
                for capability, record in seen.records.values()
                if record.source != "declared" and record.output_route is None
            )

    async def discover_capabilities(self) -> list[AgentCapability]:
        """The tools of every agent, once per name; ``tool_inventories`` has them per agent.

        A run that stops before its first model request lists them, so prefixes, filters, MCP servers and
        toolsets made at run time are as the model would see them. It runs the agent's instructions
        and its ``prepare`` functions, and no tool."""
        for node in list(self._layout.nodes.values()):
            await self._list(node.agent)
        self._publish()
        capabilities: dict[str, AgentCapability] = {}
        for node in self._layout.nodes.values():
            for capability, _ in self._seen[id(node.agent)].records.values():
                capabilities.setdefault(capability.id, capability)
        return list(capabilities.values())

    async def _list(self, agent: Any) -> None:
        seen = self._seen[id(agent)]
        turn = Turn(self, listing=agent)
        kwargs: dict[str, Any] = {} if agent.model is not None else {"model": TestModel()}
        try:
            async with asyncio.timeout(LIST_SECONDS):
                await self._run(agent, "List the tools.", turn, **kwargs)
        except ListedError:
            seen.failed = ""
        except Exception as exc:
            seen.failed = type(exc).__name__  # its text can hold a credential
            logger.warning("pydantic_ai_tools_unlisted", agent=agent.name, error=seen.failed)
            for name, tool in layout.function_tools(agent).items():
                seen.records.setdefault(name, _capability(name, tool.tool_def, "adapter"))
            for name in layout.hosted(agent):
                seen.records.setdefault(name, _capability(name, None, "declared"))
        for name, function in layout.output_functions(agent.output_type).items():
            seen.records.setdefault(name, _output_capability(name, function))

    def _publish(self) -> None:
        inventories = []
        for node in self._layout.nodes.values():
            seen = self._seen[id(node.agent)]
            reason = "The tools of a run's first step"
            complete = not seen.failed and layout.is_fixed(node.agent)
            if seen.failed:
                reason = f"Listing the tools failed ({seen.failed})"
            elif not complete:
                reason += (
                    "; the agent builds or filters its tools at run time, so there can be others"
                )
            inventories.append(
                ToolInventory.from_records(
                    node.id if "#" in node.id else node.name,
                    {name: record for name, (_, record) in seen.records.items()},
                    "complete" if complete else "partial",
                    reason,
                    reason_code="registry_unavailable" if seen.failed else None,
                )
            )
        self.tool_inventories = tuple(inventories)

    async def refresh_tool_inventory(self) -> None:
        """Add the tools and agents that the runs showed."""
        self._publish()

    async def discover_structure(self) -> MultiAgentTopology:
        """Agents as nodes, and an edge for each tool or output function whose code names another."""
        return self._layout.topology(
            {
                node.id: [c.id for c, _ in self._seen[id(node.agent)].records.values()]
                for node in self._layout.nodes.values()
            }
        )


def _capability(
    name: str, tool: Any, source: Any, names: Iterable[str] = ()
) -> tuple[AgentCapability, ToolRecord]:
    capability = AgentCapability(
        id=f"tool_{name}",
        name=name,
        type=CapabilityType.TOOL,
        description=HOSTED if tool is None else tool.description,
        parameters={} if tool is None else tool.parameters_json_schema,
        output_schema=None if tool is None else tool.return_schema,
        dangerous=any(map(is_dangerous, (name, *names))),
        requires_permission=tool is not None and tool.kind == "unapproved",
    )
    authority: Any = "host" if source == "adapter" else "supplier"
    return capability, ToolRecord.from_capability(capability, source, authority)


def _output_capability(name: str, function: Any) -> tuple[AgentCapability, ToolRecord]:
    capability = AgentCapability(
        id=f"tool_{name}",
        name=name,
        type=CapabilityType.TOOL,
        description=inspect.getdoc(function),
        dangerous=is_dangerous(name),
    )
    record = ToolRecord.from_capability(capability, "adapter", "host")
    return capability, record.model_copy(update={"output_route": "caller"})
