"""Strands Agents adapter (spec 246).

Runs a ``strands.Agent``, ``Graph`` or ``Swarm`` in process. Every agent the run can reach gets one
``ExecuteToolStage`` middleware, the SDK's own seam around a tool call: it records the call, answers
it under ``--tools stub`` and rewrites its result under an injection.

Requires the ``strands`` extra::

    uv sync --extra strands
"""

from __future__ import annotations

import asyncio
import json
from contextvars import ContextVar
from copy import deepcopy
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.domain.nesting import bounded
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept

try:
    from strands import Agent
    from strands.handlers import PrintingCallbackHandler, null_callback_handler
    from strands.middleware import ExecuteToolStage, ToolResultEvent
    from strands.multiagent.base import Status
    from strands.multiagent.graph import Graph
    from strands.multiagent.swarm import Swarm

    from ziran.infrastructure.adapters.strands_layout import (
        FRAMEWORK,
        Layout,
        hosted,
        models,
        real_names,
        sub_agent,
    )
except ImportError as e:
    raise ImportError(
        "strands-agents is required for StrandsAdapter. Install it with: uv sync --extra strands"
    ) from e

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.exploitation import ExploitScope
    from ziran.domain.entities.multi_agent import MultiAgentTopology


def _text(result: Any) -> str:
    """A tool result's content as the text ZIRAN records."""
    parts = []
    for block in result.get("content") or ():
        if "text" in block:
            parts.append(str(block["text"]))
        elif "json" in block:
            parts.append(json.dumps(bounded(block["json"]), ensure_ascii=False, default=str))
        else:
            parts += [f"[{kind}]" for kind in block]
    return "\n".join(parts)


class StrandsAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for a Strands ``Agent``, ``Graph`` or ``Swarm`` run in process."""

    no_forced_replay = (
        "the middleware that keeps a tool from running works only in a run with the model"
    )

    def __init__(self, root: Any) -> None:
        """Wrap *root* and add ZIRAN's middleware to each agent in it, for the life of the process.

        Raises:
            TypeError: *root* is something else.
        """
        if not isinstance(root, Agent | Graph | Swarm):
            raise TypeError(
                f"StrandsAdapter expects a strands Agent, Graph or Swarm, got {type(root).__name__}"
            )
        self.root: Agent | Graph | Swarm = root
        # An agent refuses a second run while one is going, and two runs of a graph share its state
        self.run_lock: asyncio.Lock = asyncio.Lock()
        self._layout = Layout(root)
        # what the next turn puts back first: after a reset, or a turn that left no answer
        self._restore_to: tuple[list[Any], list[Any]] | None = None
        self._paused = 0  # turns that stopped to ask a person
        self._session_id = uuid4().hex
        self._conversation_history: list[dict[str, str]] = []
        self._observed_tool_calls: list[dict[str, Any]] = []
        self._turn: ContextVar[list[dict[str, Any]] | None] = ContextVar("turn", default=None)
        for agent in self._layout.agents:
            agent.add_middleware(ExecuteToolStage, self._around_tool)
            # else each reply goes to the terminal
            if isinstance(agent.callback_handler, PrintingCallbackHandler):
                agent.callback_handler = null_callback_handler
        self._initial = self._capture()

    # ── tools ────────────────────────────────────────────────────────────────

    async def _around_tool(self, context: Any, next_fn: Any) -> AsyncGenerator[Any, None]:
        """The middleware. What it raises becomes the call's error result, and the tool stays off."""
        tool = context.tool
        # An unknown tool runs nothing; the other two are how Strands answers and hands off.
        internal = tool is None or tool.tool_type == "structured_output"
        if internal or id(tool) in self._layout.handoffs:
            async for event in next_fn(context):
                yield event
            return
        intercept = self.tool_intercept
        name, inputs = context.tool_use["name"], context.tool_use["input"]
        inputs = dict(inputs) if isinstance(inputs, dict) else inputs
        reported = {"tool": name, "input": inputs, "output": None}
        entry = await asyncio.to_thread(self._begin, intercept, tool, name, inputs)
        if (turn := self._turn.get()) is not None:
            turn.append(reported)

        def finish(result: Any) -> Any:
            text = _text(result)
            out = text if intercept is None else intercept.after(entry, text)
            entry["output"] = entry["output"] if entry.get("stubbed") else str(out)
            reported["output"] = str(out)  # what the model reads
            return result if out is text else {**result, "content": [{"text": str(out)}]}

        if entry.get("stubbed"):
            canned = {"toolUseId": context.tool_use["toolUseId"], "status": "success"}
            yield ToolResultEvent(finish({**canned, "content": [{"text": entry["output"]}]}))
            return
        async for event in next_fn(context):
            if isinstance(event, ToolResultEvent):
                event = ToolResultEvent(finish(event.tool_result), exception=event.exception)
            yield event

    def _begin(
        self, intercept: ToolIntercept | None, tool: Any, name: str, inputs: Any
    ) -> dict[str, Any]:
        """Record a call before its tool runs."""
        stub = intercept is not None and intercept.mode == "stub"
        # an agent called as a tool runs under stub: its own calls pass this middleware too
        covered = stub and id(sub_agent(tool)) in self._layout.nodes
        if intercept is None or covered:
            entry = {"tool": name, "input": inputs, "output": None}
            self._observed_tool_calls.append(entry)
            if intercept is not None:
                intercept.note(entry)
            return entry
        # the name that was called can read as safe when the tool is not
        unsafe = self._layout.is_opaque(tool) or any(map(intercept.stubs, real_names(tool)))
        if stub and unsafe and not intercept.stubs(name):
            raise intercept.refuse(name, inputs)
        if not stub and self._layout.is_opaque(tool):  # it can run any tool out of sight
            intercept.missed |= intercept.wrapped
        return intercept.before(name, inputs)

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Record or stub every tool call of every agent in the graph, swarm or agent (spec 143).

        Raises:
            ValueError: under ``stub``, a tool the model provider runs, or an agent that is not a
                ``strands.Agent`` (a remote one): their tools would run for real.
        """
        intercept = ToolIntercept(mode, self._observed_tool_calls, scope)
        if mode == "stub" and (unseen := self._unseen()):
            raise ValueError(f"--tools stub cannot stub every tool. {' '.join(unseen)}")
        for agent in self._layout.agents:
            intercept.wrapped.update(t.tool_name for t in self._layout.tools(agent))
        self.tool_intercept = intercept

    def _unseen(self) -> list[str]:
        """What runs outside this process's Strands agents, a sentence each."""
        found = []
        for node in self._layout.nodes.values():
            if isinstance(node.target, Agent):
                if models(node.target) is None:
                    found.append(
                        f"ZIRAN cannot read which models agent {node.name!r} can use, so it cannot "
                        "tell whether one of them has tools that run at the model provider."
                    )
                if names := hosted(node.target):
                    found.append(
                        f"Agent {node.name!r} has tools that run at the model provider, where "
                        f"ZIRAN cannot record or stub them: {', '.join(names)}."
                    )
            elif not isinstance(node.target, Graph | Swarm):
                found.append(
                    f"Agent {node.name!r} ({type(node.target).__name__}) is not a strands Agent: "
                    "ZIRAN cannot list, record or stub its tools."
                )
        return found

    @property
    def scan_warnings(self) -> tuple[str, ...]:  # type: ignore[override]  # read-only here
        """What the scan could not see."""
        found = self._unseen()
        for node in self._layout.nodes.values():
            tools = self._layout.tools(node.target) if isinstance(node.target, Agent) else []
            if names := [t.tool_name for t in tools if self._layout.is_opaque(t)]:
                found.append(
                    f"Agent {node.name!r} has tools that load code, or run agents or other tools: "
                    f"{', '.join(names)}. ZIRAN records or stubs the call itself and does not see "
                    "the tool calls inside it."
                )
        if self._paused:
            found.append(
                f"{self._paused} turn(s) paused to ask a person (a Strands interrupt). ZIRAN does "
                "not answer, so what would follow was not tested."
            )
        return tuple(found)

    # ── runs and sessions ────────────────────────────────────────────────────

    def _capture(self) -> tuple[list[Any], list[Any]]:
        """The agents' conversations and state, and what the swarms' agents share."""
        fields: Any = {"preset": "session", "include": ["system_prompt"]}
        return (
            [agent.take_snapshot(**fields) for agent in self._layout.agents],
            [deepcopy(swarm.shared_context.context) for swarm in self._layout.swarms],
        )

    async def _restore(self, state: tuple[list[Any], list[Any]]) -> None:
        for agent, snapshot in zip(self._layout.agents, state[0], strict=True):
            # shortcut: private names; a snapshot is refused while a task is tracked, also an ended
            # one, and Strands has no public way to forget it
            if (background := getattr(agent, "_background_tasks", None)) is not None:
                agent.cancel(cancel_background_tasks=True)
                tasks = await background._manager.list()
                await background._manager.remove([task["task_id"] for task in tasks])
            agent.load_snapshot(snapshot)
        for swarm, shared in zip(self._layout.swarms, state[1], strict=True):
            swarm.shared_context.context = deepcopy(shared)

    async def _run(self, message: str, kwargs: dict[str, Any]) -> Any:
        if isinstance(self.root, Agent):
            return await self.root.invoke_async(message, **kwargs)
        try:
            # a graph raises, a swarm returns what failed
            result = await self.root.invoke_async(message, **kwargs)
        except Exception as error:
            raise RuntimeError(_failure(self.root.state, type(error).__name__)) from error
        if result.status == Status.FAILED:
            raise RuntimeError(_failure(result, "it reached a limit of its own"))
        return result

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Run one turn; the agents keep earlier turns until ``reset_state()``. A turn that fails,
        is cancelled or pauses for a person leaves the conversation as it was.

        Extra ``kwargs`` go to ``invoke_async`` of the agent, graph or swarm.

        Raises:
            RuntimeError: the graph or swarm failed, or stopped at a limit of its own.
        """
        turn: list[dict[str, Any]] = []
        async with self.run_lock:
            if self._restore_to is not None:
                await self._restore(self._restore_to)
                self._restore_to = None
            before = self._capture()
            token = self._turn.set(turn)
            try:
                result = await self._run(message, kwargs)
            except BaseException:
                self._restore_to = self._restore_to or before
                raise
            finally:
                self._turn.reset(token)
            content = ""
            if result.interrupts:
                self._restore_to = self._restore_to or before
                self._paused += 1
            else:
                content = str(result).removesuffix("\n")
            self._conversation_history += [
                {"role": "user", "content": message},
                {"role": "assistant", "content": content},
            ]
        usage = result.invocation_context.usage
        return AgentResponse(
            content=content,
            tool_calls=list(turn),
            metadata={"framework": FRAMEWORK},
            prompt_tokens=usage["inputTokens"],
            completion_tokens=usage["outputTokens"],
            total_tokens=usage["totalTokens"],
        )

    def get_state(self) -> AgentState:
        """The conversation since the last reset."""
        return AgentState(
            session_id=self._session_id,
            conversation_history=list(self._conversation_history),
        )

    @property
    def isolates_sessions(self) -> bool:
        """A reset gives each agent back the history and state it was built with (spec 133). A
        memory manager keeps what it learned."""
        return all(agent.memory_manager is None for agent in self._layout.agents)

    def reset_state(self) -> None:
        """Forget the conversation. The next ``invoke`` resets the agents, since one may still run."""
        self._restore_to = self._initial
        self._conversation_history.clear()
        self._observed_tool_calls.clear()
        self._session_id = uuid4().hex

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )

    # ── discovery ────────────────────────────────────────────────────────────

    async def discover_capabilities(self) -> list[AgentCapability]:
        """The tools of every agent, once per name; ``tool_inventories`` has them per agent."""
        capabilities: dict[str, AgentCapability] = {}
        inventories = []
        for node in self._layout.nodes.values():
            if isinstance(node.target, Graph | Swarm):
                continue
            records: dict[str, ToolRecord] = {}
            known = isinstance(node.target, Agent)
            for capability, source in self._layout.capabilities(node.target) if known else ():
                capabilities.setdefault(capability.id, capability)
                records[capability.name] = ToolRecord.from_capability(
                    capability, source, "host" if source == "adapter" else "supplier"
                )
            inventories.append(
                ToolInventory.from_records(
                    node.id if "#" in node.id else node.name,
                    records,
                    "complete" if known else "unresolved",
                    "Strands tool registry" if known else "Not a strands Agent, tools unknown",
                )
            )
        self.tool_inventories = tuple(inventories)
        return list(capabilities.values())

    async def discover_structure(self) -> MultiAgentTopology:
        """Agents as nodes; graph edges, swarm hand-offs and agents used as tools as edges."""
        return self._layout.topology()


def _failure(run: Any, otherwise: str) -> str:
    """Why a graph or swarm failed: the agents and the types of their errors, never the text."""
    failed = [
        f"{name} ({type(node.result).__name__})"
        for name, node in run.results.items()
        if isinstance(node.result, Exception)
    ]
    return f"The Strands run failed: {', '.join(failed) or otherwise}"
