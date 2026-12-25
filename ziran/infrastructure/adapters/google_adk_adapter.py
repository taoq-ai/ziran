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
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from ziran.application.knowledge_graph.role_typing import SINKS, tool_roles
from ziran.domain.attempt_scope import record_call
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.infrastructure.adapters.tool_intercept import (
    REFUSED_RESULT,
    InterceptsTools,
    ToolIntercept,
)

try:
    from google.adk.agents import LlmAgent
    from google.adk.agents.run_config import RunConfig, ToolThreadPoolConfig
    from google.adk.apps import App
    from google.adk.artifacts import InMemoryArtifactService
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
        is_internal,
        is_opaque,
        opaque_note,
        own_problems,
        problems,
        real_names,
        runs_agents,
        tools_of,
    )
    from ziran.infrastructure.adapters.google_adk_plugin import NAME, Plugin, Turn, scanning
except ImportError as e:
    raise ImportError(
        "google-adk 2.14 or later is required for GoogleADKAdapter. "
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


def _text(result: Any) -> str:
    """A tool result as the text ZIRAN records."""
    if result is None or isinstance(result, str):
        return result or ""
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except (TypeError, ValueError):  # a key that is no text, or a loop
        return str(result)


class GoogleADKAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for a Google ADK root agent, workflow or ``App`` run in process."""

    def __init__(self, root: Any) -> None:
        """Wrap *root*. The ``App`` stays as it is; each run gets a copy with ZIRAN's plugin.

        Raises:
            TypeError: *root* is something else.
        """
        if not isinstance(root, App | BaseNode):
            raise TypeError(
                f"GoogleADKAdapter expects an ADK agent, workflow or App, got {type(root).__name__}"
            )
        self._app = root if isinstance(root, App) else App(name=NAME, root_agent=root)
        self.root: Any = self._app.root_agent
        # The agents and tools are shared objects, and so is what a tool keeps in memory
        self.run_lock: asyncio.Lock = asyncio.Lock()
        self._paused = 0  # turns that stopped to wait for a person
        self._notes: dict[str, None] = {}  # what only a run or a toolset could tell, in order
        self._listed: dict[str, set[str]] = {}  # tools by agent, from the last discovery
        self._late: dict[str, dict[str, None]] = {}  # tools that came after it
        self._observed_tool_calls: list[dict[str, Any]] = []
        self._services: tuple[Any, Any, Any]
        self._session_id: str
        self._conversation_history: list[dict[str, str]]
        self.reset_state()

    # ── tools ────────────────────────────────────────────────────────────────

    async def _around_tool(self, turn: Turn, tool: Any, call: Any, inputs: Any, agent: Any) -> Any:
        """Run, stub or refuse one call that nothing else of the agent stopped."""
        intercept = self.tool_intercept
        reported = {"tool": tool.name, "input": inputs, "output": None}
        turn.calls.append(reported)
        if is_opaque(tool):
            self._notes[opaque_note(agent.name, tool)] = None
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
                record_call(entry)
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

    def _refuse_unseen(self) -> None:
        if unseen := problems(self.root):
            raise ValueError(f"--tools stub cannot stub every tool. {' '.join(unseen)}")

    def _note(self, sentences: list[str]) -> None:
        """What a run showed: it stops a stubbed turn, and is a warning otherwise."""
        self._notes.update(dict.fromkeys(sentences))
        if sentences and self.tools_mode == "stub":
            raise RuntimeError(f"--tools stub cannot stub every tool. {' '.join(sentences)}")

    def _starting(self, agent: Any) -> None:
        """Check an agent that starts now, also one that a tool or a toolset has made."""
        self._note(own_problems(agent))

    def _nested(self, root: Any) -> None:
        """Check the agents of a run that a tool's body starts."""
        self._note(problems(root))

    def _live(self, root: Any) -> None:
        self._note(
            [f"A tool started a live run of agent {root.name!r}, whose calls ZIRAN cannot stub."]
        )

    def _requesting(self, agent: Any, request: Any) -> None:
        """Check what the model is about to be offered."""
        if (found := hosted_in(request.config)) and not own_problems(agent):
            self._note([hosted_note(agent.name, found)])
        if self._listed:
            known = self._listed.get(agent.name, set()) | {sub.name for sub in agent.sub_agents}
            late = {n: None for n, t in request.tools_dict.items() if not is_internal(t)}
            if new := {n: None for n in late if n not in known}:
                self._late.setdefault(agent.name, {}).update(new)

    @property
    def scan_warnings(self) -> tuple[str, ...]:  # type: ignore[override]  # read-only here
        """What the scan could not see."""
        found = problems(self.root)
        for node in Layout(self.root).nodes.values():
            found += [opaque_note(node.name, t) for t in given_tools(node.target) if is_opaque(t)]
        found += self._notes
        found += [
            f"Agent {name!r} was offered tools during the run that ZIRAN did not find at the start: "
            f"{', '.join(tools)}. Their calls are recorded, and stubbed under stub."
            for name, tools in self._late.items()
        ]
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
        kwargs.setdefault(  # or a synchronous tool stops the event loop, and every timeout
            "run_config", RunConfig(tool_thread_pool_config=ToolThreadPoolConfig())
        )
        async with self.run_lock:
            if self.tools_mode == "stub":
                self._refuse_unseen()
            before = self._services
            # shortcut: a failed turn keeps what the agent's own code put in the memory service,
            # which has a lock and cannot be copied; a reset clears it
            sessions, artifacts = deepcopy(before[:2])
            runner = Runner(
                # the user's App stays as it is
                app=self._app.model_copy(update={"plugins": [Plugin(turn), *self._app.plugins]}),
                session_service=sessions,
                artifact_service=artifacts,
                memory_service=before[2],
                auto_create_session=True,
            )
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
        reply.tool_calls = list(turn.calls)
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
                            ]
                        )
                self._code(turn, part)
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

    def _code(self, turn: Turn, part: Any) -> None:
        """Record code that a code executor ran, and its output: no tool call shows it."""
        if (code := part.executable_code) is not None:
            entry = {"tool": "code_executor", "input": {"code": code.code}, "output": None}
            self._observed_tool_calls.append(entry)
            record_call(entry)
            turn.calls.append(entry)
        elif (result := part.code_execution_result) is not None:
            for entry in reversed(turn.calls):
                if entry["tool"] == "code_executor" and entry["output"] is None:
                    entry["output"] = result.output or ""
                    break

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

    async def discover_capabilities(self) -> list[AgentCapability]:
        """The tools of every agent, once per name; ``tool_inventories`` has them per agent."""
        found: dict[str, AgentCapability] = {}
        inventories = []
        for node in Layout(self.root).nodes.values():
            tools, failed = await tools_of(node.target)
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
        for name in self._late.keys() - self._listed.keys():  # an agent that only a run showed
            traced = {tool: ToolRecord(source="trace") for tool in self._late[name]}
            reason = "Started by a tool during the scan"
            inventories.append(
                ToolInventory.from_records(name, traced, "partial", reason, reason_code="trace")
            )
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
            reason = "A toolset did not list its tools"
            return ToolInventory.from_records(
                agent, records, "partial", reason, reason_code="registry_unavailable"
            )
        if node.name in self._late:
            reason = "A toolset added tools during the scan"
            return ToolInventory.from_records(
                agent, records, "partial", reason, reason_code="refresh_changed"
            )
        return ToolInventory.from_records(agent, records, "complete", "ADK agent tools")

    async def refresh_tool_inventory(self) -> None:
        """List the tools again when a run met one that the first list lacked."""
        if self._late:
            await self.discover_capabilities()

    async def discover_structure(self) -> MultiAgentTopology:
        """Agents and workflow agents as nodes; transfers, agents used as tools and the order of a
        workflow as edges."""
        layout = Layout(self.root)
        tools = {}
        for node in layout.nodes.values():
            listed, _ = await tools_of(node.target)
            tools[node.id] = [capability(tool)[0].id for tool in listed]
        return layout.topology(tools)
