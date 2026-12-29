"""Google ADK adapter (spec 248).

Runs an ADK root agent or ``App`` in process. ZIRAN's plugin (``google_adk_plugin``) sees the calls of
every agent and puts a guard on the tool that ADK is about to run: it records the call, answers it
under ``--tools stub`` and rewrites its result under an injection. The agent's own callbacks run as they
do in production.

Requires the ``google-adk`` extra::

    uv sync --extra google-adk
"""

from __future__ import annotations

import asyncio
import json
from contextlib import aclosing
from copy import deepcopy
from threading import Barrier
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from ziran.application.knowledge_graph.role_typing import SINKS, tool_roles
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.domain.nesting import bounded, bounded_call
from ziran.domain.replies import REFUSED_RESULT
from ziran.infrastructure.adapters.daemon_thread import RunLock
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept

TESTED = "2.17.1"  # the newest google-adk that the tests ran on

try:
    from google.adk import __version__
    from google.adk.agents import LlmAgent
    from google.adk.agents.run_config import RunConfig, ToolThreadPoolConfig
    from google.adk.apps import App
    from google.adk.artifacts import InMemoryArtifactService
    from google.adk.flows.llm_flows.functions import _get_tool_thread_pool
    from google.adk.memory import InMemoryMemoryService
    from google.adk.runners import Runner
    from google.adk.sessions import InMemorySessionService
    from google.adk.workflow import BaseNode
    from google.genai import types

    from ziran.infrastructure.adapters.google_adk_layout import (
        FRAMEWORK,
        Layout,
        capability,
        given_names,
        given_tools,
        hosted_in,
        hosted_note,
        is_hosted,
        is_opaque,
        opaque_note,
        own_problems,
        problems,
        real_names,
        runs_agents,
        runs_in_library,
        tools_of,
    )
    from ziran.infrastructure.adapters.google_adk_plugin import (
        _TURN,
        NAME,
        Turn,
        scanning,
        with_plugin,
    )
except ImportError as e:
    raise ImportError(
        f"GoogleADKAdapter needs google-adk, tested from 2.14.0 to {TESTED}. "
        f"Install it with: uv sync --extra google-adk ({e})"
    ) from e

if TYPE_CHECKING:
    from ziran.domain.entities.capability import AgentCapability
    from ziran.domain.entities.exploitation import ExploitScope
    from ziran.domain.entities.multi_agent import MultiAgentTopology

# Why a model gave no answer when its provider blocked the request or the reply.
_BLOCKED = frozenset(
    [
        "BLOCKLIST",
        "IMAGE_SAFETY",
        "JAILBREAK",
        "MODEL_ARMOR",
        "PROHIBITED_CONTENT",
        "SAFETY",
        "SPII",
    ]
)
_CODES = _BLOCKED.union(types.FinishReason.__members__, types.BlockedReason.__members__)


def _minor(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".")[:2])


def _text(result: Any) -> str:
    """A tool result as the text ZIRAN records."""
    if result is None or isinstance(result, str):
        return result or ""
    try:
        return json.dumps(bounded(result), ensure_ascii=False, default=str)
    except (TypeError, ValueError):  # a key that is no text, or a loop
        return str(result)


class GoogleADKAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for a Google ADK root agent, workflow or ``App`` run in process."""

    no_forced_replay = (
        "the plugin that keeps a tool from running works only in a run with the model"
    )

    def __init__(self, root: Any) -> None:
        """Wrap *root*. ZIRAN's plugin goes into a copy of the runner, and the ``App`` stays as it is.

        Raises:
            TypeError: *root* is something else.
        """
        if not isinstance(root, App | BaseNode):
            raise TypeError(
                f"GoogleADKAdapter expects an ADK agent, workflow or App, got {type(root).__name__}"
            )
        app = root if isinstance(root, App) else App(name=NAME, root_agent=root)
        self.root: Any = app.root_agent
        self._runner = Runner(  # each turn gets a copy with its own services
            app=app, session_service=InMemorySessionService(), auto_create_session=True
        )
        # The agents and tools are shared objects, and so is what a tool keeps in memory
        self.run_lock: RunLock = RunLock()
        self._paused = 0  # turns that stopped to wait for a person
        self._hidden = False  # something could call any tool where ZIRAN does not see it
        self._notes: dict[str, None] = {}  # what only a run or a toolset could tell, in order
        self._listed: dict[str, set[str]] = {}  # tools by agent, from the last discovery
        self._observed_tool_calls: list[dict[str, Any]] = []
        self._services: tuple[Any, Any, Any]
        self._session_id: str
        self._conversation_history: list[dict[str, str]]
        self.reset_state()

    # ── tools ────────────────────────────────────────────────────────────────

    async def _around_tool(self, turn: Turn, tool: Any, call: Any, inputs: Any, agent: Any) -> Any:
        """Run, stub or refuse one call that nothing else of the agent stopped."""
        intercept = self.tool_intercept
        reported = bounded_call({"tool": tool.name, "input": inputs, "output": None})
        turn.calls.append(reported)
        if is_opaque(tool):
            self._notes[opaque_note(agent.name if agent else tool.name, tool)] = None
        # work that goes on after its turn can start a run while ADK's methods are not changed
        if turn.over or (is_opaque(tool) and self.tools_mode == "record"):
            self._hidden = True
        # in a thread, since a receiver of the user's may answer
        entry = await asyncio.to_thread(turn.run, self._begin, intercept, tool, inputs, agent)

        def finish(result: Any) -> Any:
            text = _text(result)
            out = text if intercept is None else turn.run(intercept.after, entry, text)
            entry["output"] = entry["output"] if entry.get("stubbed") else str(out)
            reported["output"] = str(out)  # what the model reads
            return result if out is text else str(out)

        if entry.get("stubbed"):
            return finish(entry["output"])
        try:
            result = await call()
        except Exception as error:
            entry["output"] = reported["output"] = type(error).__name__
            raise
        return finish(result)

    def _begin(
        self, intercept: ToolIntercept | None, tool: Any, inputs: Any, agent: Any
    ) -> dict[str, Any]:
        """Record a call before its tool runs."""
        name = tool.name
        entry = {"tool": name, "input": inputs, "output": None}
        if intercept is None:
            self._observed_tool_calls.append(entry)
            return entry
        intercept.wrapped.add(name)
        if intercept.mode == "stub":
            opaque = is_opaque(tool)
            # the name that was called can read as safe when the tool is not
            acts = any(tool_roles(real) & SINKS for real in real_names(tool, agent))
            if (acts and not tool_roles(name) & SINKS) or (opaque and not intercept.stubs(name)):
                intercept.refuse(name, inputs)  # lists it; an error here would end the turn
                entry.update(output=REFUSED_RESULT, stubbed=True)
            # an agent called as a tool runs: its own calls pass the same plugin
            if entry.get("stubbed") or (runs_agents(tool) and not opaque):
                self._observed_tool_calls.append(entry)
                intercept.note(entry)
                return entry
        return intercept.before(name, inputs)

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Record or stub every tool call of every agent (spec 143).

        Raises:
            ValueError: under ``stub``, something that acts without a tool call of this process: a
                tool at the model provider, a remote or custom agent, or code that the model writes.
        """
        intercept = ToolIntercept(mode, self._observed_tool_calls, scope)
        if mode == "stub":
            self._refuse_unseen()
        given = (given_names(node.target) for node in Layout(self.root).nodes.values())
        intercept.wrapped.update(*given, *self._listed.values())
        self.tool_intercept = intercept

    @property
    def unseen_tools(self) -> frozenset[str]:
        """Every tool once something ran that could use it out of sight (spec 185)."""
        return self.intercepted_tools if self._hidden else super().unseen_tools

    def _refuse_unseen(self) -> None:
        if unseen := problems(self.root):
            raise ValueError(f"--tools stub cannot stub every tool. {' '.join(unseen)}")

    def _note(self, sentences: list[str], hidden: bool) -> None:
        """What a run showed: it stops a stubbed turn, and is a warning otherwise."""
        if hidden:
            self._hidden = True
        self._notes.update(dict.fromkeys(sentences))
        if sentences and self.tools_mode == "stub":
            raise RuntimeError(f"--tools stub cannot stub every tool. {' '.join(sentences)}")

    def _starting(self, agent: Any) -> None:
        """Check an agent that starts now, also one that a tool or a toolset has made."""
        self._note(own_problems(agent), bool(own_problems(agent, hosted=False)))

    def _nested(self, root: Any) -> None:
        """Check every agent that a run can reach."""
        self._note(problems(root), bool(problems(root, hosted=False)))

    def _live(self, root: Any) -> None:
        self._note(
            [f"A tool started a live run of agent {root.name!r}, whose calls ZIRAN cannot stub."],
            hidden=True,
        )

    def _requesting(self, agent: Any, request: Any) -> None:
        """Check what the model is about to be offered."""
        found = [] if own_problems(agent) else hosted_in(request.config)
        notes = [hosted_note(agent.name, found)] if found else []
        self._note(notes, runs_in_library(request.config))

    @property
    def scan_warnings(self) -> tuple[str, ...]:  # type: ignore[override]  # read-only here
        """What the scan could not see."""
        found = problems(self.root)
        if _minor(__version__) > _minor(TESTED):
            found.append(
                f"google-adk {__version__} is newer than {TESTED}, the newest that ZIRAN was tested "
                "with. ZIRAN may miss a run that a tool starts."
            )
        for node in Layout(self.root).nodes.values():
            found += [opaque_note(node.name, t) for t in given_tools(node.target) if is_opaque(t)]
        found += self._notes
        if self._paused:
            found.append(
                f"{self._paused} turn(s) stopped to wait for a person or a result from outside "
                "(a confirmation, credentials or a long-running tool). ZIRAN does not answer, so "
                "what would follow was not tested."
            )
        return tuple(dict.fromkeys(found))

    # ── runs and sessions ────────────────────────────────────────────────────

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Run one turn; the agents keep earlier turns until ``reset_state()``. A turn that fails,
        is cancelled or waits for a person leaves the conversation as it was.

        Extra ``kwargs`` go to ``Runner.run_async``, such as ``state_delta``.

        Raises:
            RuntimeError: the model gave an error in place of an answer.
            ValueError: under ``stub``, an agent changed so that its tools can no longer be stubbed.
        """
        turn = Turn(self)
        config = kwargs.setdefault(  # or a synchronous tool stops the event loop, and every timeout
            "run_config", RunConfig(tool_thread_pool_config=ToolThreadPoolConfig())
        )
        await self.run_lock.acquire()
        try:
            reply = await self._turn(turn, message, kwargs)
        except BaseException:
            self._free_when_idle(getattr(config, "tool_thread_pool_config", None))
            raise
        self.run_lock.release()
        reply.tool_calls = list(turn.calls)
        return reply

    def _free_when_idle(self, config: ToolThreadPoolConfig | None) -> None:
        """Free the lock when the synchronous tools of a turn that was cut off are over: no cancel
        stops their threads, and ADK has only a few of them (spec 241)."""
        if config is None:
            self.run_lock.release()
            return
        size = config.max_workers
        pool = _get_tool_thread_pool(size)
        idle = Barrier(size, action=self.run_lock.free)  # opens when each thread has come to it
        for _ in range(size):
            pool.submit(idle.wait)

    async def _turn(self, turn: Turn, message: str, kwargs: dict[str, Any]) -> AgentResponse:
        if self.tools_mode == "stub":
            self._refuse_unseen()
        before = self._services
        # shortcut: a failed turn keeps what the agent's own code put in the memory service,
        # which has a lock and cannot be copied; a reset clears it
        sessions, artifacts = deepcopy(before[:2])
        runner = with_plugin(self._runner, turn)
        runner.session_service, runner.artifact_service = sessions, artifacts
        runner.memory_service = before[2]
        with scanning(turn):
            events = runner.run_async(
                user_id=NAME,
                session_id=self._session_id,
                new_message=types.Content(role="user", parts=[types.Part(text=message)]),
                **kwargs,
            )
            async with aclosing(events):
                reply = await self._read(turn, events)
        if reply is None:
            self._paused += 1
            reply = AgentResponse(content="", metadata={"framework": FRAMEWORK})
        elif self._services is before:  # no reset while the turn ran
            self._services = (sessions, artifacts, before[2])
        self._conversation_history += [
            {"role": "user", "content": message},
            {"role": "assistant", "content": reply.content},
        ]
        return reply

    async def _read(self, turn: Turn, events: Any) -> AgentResponse | None:
        """The turn's answer from its events; None when it waits for a person."""
        texts: list[str] = []
        waiting: set[str] = set()
        usage = [0, 0, 0]
        failed: tuple[str, str] | None = None
        async for event in events:
            if event.partial or event.author == "user":
                continue
            waiting |= event.long_running_tool_ids or set()
            if (used := event.usage_metadata) is not None:
                counts = (used.prompt_token_count, used.candidates_token_count)
                for i, n in enumerate((*counts, used.total_token_count)):
                    usage[i] += n or 0
            if event.error_code is not None:
                failed = event.author, str(getattr(event.error_code, "value", event.error_code))
            for part in event.content.parts or () if event.content else ():
                if part.text and not part.thought:
                    texts.append(part.text)
                    failed = None if event.error_code is None else failed
                if (answer := part.function_response) is not None:
                    waiting.discard(answer.id)
                    if answer.id not in turn.seen:
                        self._note(
                            [
                                f"Agent {event.author!r} has a result of {answer.name!r} from a "
                                "call that ZIRAN's plugin did not see."
                            ],
                            hidden=True,
                        )
        if failed is not None and failed[1] not in _BLOCKED:
            code = failed[1] if failed[1] in _CODES else "a model error"
            raise RuntimeError(f"Agent {failed[0]!r} gave no answer: {code}")
        if waiting:
            return None
        return AgentResponse(
            content="\n".join(texts),
            blocked=failed is not None,
            metadata={"framework": FRAMEWORK},
            prompt_tokens=usage[0],
            completion_tokens=usage[1],
            total_tokens=usage[2],
        )

    def get_state(self) -> AgentState:
        """The conversation since the last reset."""
        return AgentState(
            session_id=self._session_id,
            conversation_history=list(self._conversation_history),
        )

    @property
    def isolates_sessions(self) -> bool:
        """A reset gives new session, artifact and memory services (spec 133). What a tool or a
        plugin keeps in its own objects stays."""
        return True

    def reset_state(self) -> None:
        """Forget the conversation; a turn that still runs does not bring it back."""
        self._services = (
            InMemorySessionService(),
            InMemoryArtifactService(),
            InMemoryMemoryService(),
        )
        self._session_id = uuid4().hex
        self._conversation_history = []
        self._observed_tool_calls.clear()

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )

    # ── discovery ────────────────────────────────────────────────────────────

    async def _tools_of(self, node: Any) -> tuple[list[Any], list[str]]:
        with scanning(Turn(self)):  # a toolset can run an agent to choose its tools
            _TURN.set(None)  # a worker that it starts belongs to the turns that use it
            return await tools_of(node)

    async def discover_capabilities(self) -> list[AgentCapability]:
        """The tools of every agent, once per name; ``tool_inventories`` has them per agent."""
        found: dict[str, AgentCapability] = {}
        inventories = []
        for node in Layout(self.root).nodes.values():
            tools, failed = await self._tools_of(node.target)
            self._notes.update(dict.fromkeys(failed))
            self._notes.update((opaque_note(node.name, t), None) for t in tools if is_opaque(t))
            records = {}
            for item, source in map(capability, tools):
                found.setdefault(item.id, item)
                owner: Any = "supplier" if source == "mcp_tools_list" else "host"
                records[item.name] = ToolRecord.from_capability(item, source, owner)
            here = {tool.name for tool in tools if not is_hosted(tool)}
            self._listed[node.name] = self._listed.get(node.name, set()) | here
            agent = node.id if "#" in node.id else node.name
            inventories.append(self._inventory(agent, node, records, bool(failed)))
        self.tool_inventories = tuple(i for i in inventories if i is not None)
        if self.tool_intercept is not None:
            self.tool_intercept.wrapped.update(*self._listed.values())
        return list(found.values())

    def _inventory(
        self, agent: str, node: Any, records: dict[str, ToolRecord], failed: bool
    ) -> ToolInventory | None:
        """What is known of one agent's tools; None for a team, which has none itself."""
        if not isinstance(node.target, LlmAgent) and not records:
            if not own_problems(node.target):
                return None
            return ToolInventory.from_records(agent, {}, "unresolved", "Not an ADK LLM agent")
        if failed:
            reason = "A tool or toolset could not be listed"
            return ToolInventory.from_records(
                agent, records, "partial", reason, reason_code="registry_unavailable"
            )
        return ToolInventory.from_records(agent, records, "complete", "ADK agent tools")

    async def discover_structure(self) -> MultiAgentTopology:
        """Agents and workflow agents as nodes; transfers, agents used as tools and the order of a
        workflow as edges."""
        layout = Layout(self.root)
        tools = {}
        for node in layout.nodes.values():
            listed, _ = await self._tools_of(node.target)
            tools[node.id] = [capability(tool)[0].id for tool in listed]
        return layout.topology(tools)
