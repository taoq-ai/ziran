"""Claude Agent SDK adapter (spec 245).

Wraps the ``ClaudeAgentOptions`` an agent runs with. The SDK starts the Claude Code program as a
child process and talks to it over stdin and stdout; the built-in tools (``Bash``, ``Write``) run
in that program. Each turn starts one program and ends it: a later turn of a ziran session resumes
a fork of the turn before it, so two attacks at once never share a process or a transcript.

The SDK's own hooks record and stub every call, those of subagents included. A hook that raises or
times out blocks its call, and a program that cannot promise that gets no prompt.

Requires the ``claude-agent-sdk`` extra::

    uv sync --extra claude-agent-sdk
"""

from __future__ import annotations

import asyncio
import json
import re
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from packaging.version import Version

from ziran.domain.attempt_scope import record_call
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.claude_code import (
    CLAUDE_CODE_BUILTIN_TOOLS,
    SESSION_AGENT,
    claude_code_tool_capability,
)
from ziran.domain.entities.multi_agent import (
    AgentEdge,
    AgentNode,
    DelegationPattern,
    MultiAgentTopology,
)
from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord
from ziran.domain.interfaces.adapter import AgentResponse, AgentState, BaseAgentAdapter
from ziran.infrastructure.adapters.tool_intercept import (
    STUB_RESULT,
    InterceptsTools,
    ToolIntercept,
)
from ziran.infrastructure.logging.logger import get_logger

try:
    from claude_agent_sdk import (
        AssistantMessage,
        ClaudeAgentOptions,
        ClaudeSDKClient,
        HookMatcher,
        ResultMessage,
        SystemMessage,
        ToolResultBlock,
        ToolUseBlock,
        UserMessage,
        delete_session,
    )
except ImportError as e:
    raise ImportError(
        "claude-agent-sdk is required for ClaudeAgentSDKAdapter. "
        "Install it with: uv sync --extra claude-agent-sdk"
    ) from e

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.exploitation import ExploitScope

logger = get_logger(__name__)

FRAMEWORK = "claude-agent-sdk"
NODE_ID_PREFIX = "claude_agent_sdk:"
HOOK_SECONDS = 60.0  # after that the program blocks the call it asked about
LIST_SECONDS = 90.0  # starting the program and its MCP servers
#: The first program that asks a hook about the shell commands a skill runs while it loads.
STUB_VERSION = Version("2.1.332")
#: Tools that only move the conversation: they run in every mode. The calls of a subagent pass the
#: same hooks as those of its parent.
_SESSION_TOOLS = frozenset({"Agent", "Task", "ToolSearch", "StructuredOutput", "SubagentHandback"})
#: The built-in tools that ``stub`` lets run. Every other one is stubbed, whatever its name says.
_READ_TOOLS = frozenset({"Read", "Glob", "Grep"})
#: What the program loads from the machine whatever ``setting_sources`` says.
_NOTHING_PERSONAL = {"CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1", "ENABLE_CLAUDEAI_MCP_SERVERS": "false"}


class _Intercept(ToolIntercept):
    """The shared policy, with what is known of the built-in tools in place of their names."""

    def stubs(self, name: str) -> bool:
        builtin = not name.startswith("mcp__")
        return super().stubs(name) or (
            self.mode == "stub" and builtin and name not in _READ_TOOLS | _SESSION_TOOLS
        )

    def before(self, name: str, inputs: Any) -> dict[str, Any]:
        if name not in _SESSION_TOOLS:
            return super().before(name, inputs)
        entry: dict[str, Any] = {"tool": name, "input": inputs, "output": None}
        self.calls.append(entry)
        record_call(entry)
        if self.mode == "stub" and inputs.get("isolation"):  # a git worktree, or a cloud machine
            entry.update(output=STUB_RESULT, stubbed=True)
            self.stubbed.append(entry)
        return entry


def _readable(name: str, response: Any) -> tuple[str, Callable[[str], Any]] | None:
    """The text of a tool's *response* that the model reads, and how to put another in its place.
    None when the program would drop the replacement: a built-in tool's result keeps its shape."""
    if name.startswith("mcp__"):
        if isinstance(response, str):
            return response, lambda text: text
        blocks = response if isinstance(response, list) else []
        texts = [b["text"] for b in blocks if b.get("type") == "text"]
        if len(texts) != len(blocks) or not blocks:
            return json.dumps(response, ensure_ascii=False, default=str), lambda text: text
        return "\n".join(texts), lambda text: [{"type": "text", "text": text}]
    if name == "Bash" and isinstance(response.get("stdout"), str):
        return response["stdout"], lambda text: {**response, "stdout": text}
    file = response.get("file") if name == "Read" else None
    if isinstance(file, dict) and isinstance(file.get("content"), str):
        return file["content"], lambda text: {**response, "file": {**file, "content": text}}
    return None


def _result_text(content: Any) -> str:
    if isinstance(content, list):
        return "\n".join(str(b.get("text", b.get("type"))) for b in content)
    return str(content or "")


def _grants(rules: list[str], name: str) -> bool:
    """Whether one of *rules* (``Write``, ``Bash(ls *)``, ``mcp__kit``, ``mcp__kit__*``) names it."""
    bases = [r.split("(", 1)[0] for r in rules]
    return name in bases or any(
        name.startswith(b.removesuffix("*").removesuffix("__") + "__")
        for b in bases
        if b.startswith("mcp__")
    )


async def _mcp_tools(server: Any) -> list[Any]:
    """The tools of an in-process MCP *server*, with descriptions, which the program leaves out."""
    import mcp
    from mcp.shared import memory

    connect: Any = getattr(mcp, "Client", None)  # mcp 2, or the helper of mcp 1
    connect = connect or getattr(memory, "create_connected_server_and_client_session")  # noqa: B009
    async with connect(server) as client:
        return list((await client.list_tools()).tools)


def _forget(sessions: list[str]) -> None:
    """Delete the transcripts of ziran's own *sessions*."""
    while sessions:
        with suppress(OSError, ValueError):  # the agent keeps them in a folder of its own
            delete_session(sessions.pop())


class ClaudeAgentSDKAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for an agent built on the Claude Agent SDK, given as its ``ClaudeAgentOptions``."""

    def __init__(self, options: Any) -> None:
        """Wrap *options*, the ``ClaudeAgentOptions`` the agent runs with.

        Raises:
            TypeError: *options* is something else.
        """
        if not isinstance(options, ClaudeAgentOptions):
            raise TypeError(
                "ClaudeAgentSDKAdapter expects a claude_agent_sdk.ClaudeAgentOptions, "
                f"got {type(options).__name__}"
            )
        self.options = options
        self._resume: str | None = None  # the program's session of the last turn
        self._spent = (0, 0)  # the tokens it counted so far, which the next turn counts again
        self._running = 0
        self._sessions: list[str] = []  # the transcripts ziran's turns wrote
        self._session_id = uuid4().hex
        self._conversation_history: list[dict[str, str]] = []
        self._observed_tool_calls: list[dict[str, Any]] = []
        self._listed: dict[str, Any] = {}
        self._broken = ""  # why stub mode no longer holds
        weakref.finalize(self, _forget, self._sessions)

    def _options(self, hooks: dict[Any, Any], **changes: Any) -> ClaudeAgentOptions:
        """The agent's options for one program that loads nothing personal and joins no session."""
        o = self.options
        return replace(
            o,
            hooks=hooks,
            # None would load the settings, hooks, MCP servers and memory files of the machine
            setting_sources=o.setting_sources if o.setting_sources is not None else [],
            env={**_NOTHING_PERSONAL, **o.env},
            continue_conversation=False,
            session_id=None,
            session_store=None,
            **changes,
        )

    async def _check(self, client: ClaudeSDKClient) -> None:
        """Refuse a program whose skills could run a command that no hook sees, before a prompt."""
        found = (await client.get_server_info() or {}).get("claude_code_version")
        if self.tools_mode == "stub" and (not found or Version(found) < STUB_VERSION):
            raise ValueError(
                f"--tools stub needs Claude Code {STUB_VERSION} or later, this agent runs {found}"
            )

    async def _list(self) -> dict[str, Any]:
        """What a session offers: its first message, read from a prompt that a hook stops before
        the model gets it, with the state of the MCP servers as ``servers``."""

        async def stop(*_: Any) -> Any:
            return {"decision": "block", "reason": "ziran only lists the tools"}

        listed: dict[str, Any] = {}
        hooks = {"UserPromptSubmit": [HookMatcher(hooks=[stop], on_failure="block")]}
        async with (
            asyncio.timeout(LIST_SECONDS),
            ClaudeSDKClient(self._options(hooks, wait_for_background_agents=False)) as client,
        ):
            await self._check(client)
            await client.query("list")
            async for message in client.receive_response():
                if isinstance(message, SystemMessage) and message.subtype == "init":
                    listed = dict(message.data)
                    self._sessions.append(listed["session_id"])
            listed["servers"] = (await client.get_mcp_status())["mcpServers"]
        # the program still lists the Agent tool under its old name; calls carry the new one
        listed["tools"] = ["Agent" if t == "Task" else t for t in listed["tools"]]
        return listed

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Record or stub each call through the SDK's hooks (spec 143). It starts the program once,
        without a model call, so that a scan which cannot stub stops here.

        Raises:
            ValueError: the program does not start, or it is too old for ``stub``.
        """
        self.tool_intercept = _Intercept(mode, self._observed_tool_calls, scope)
        try:
            with ThreadPoolExecutor(1) as pool:  # a loop may run in this thread
                self._listed = pool.submit(asyncio.run, self._list()).result()
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"Claude Code did not start: {type(exc).__name__}") from exc
        # the results that can carry an injection; the hooks see every call
        self.tool_intercept.wrapped.update(
            t for t in self._listed["tools"] if t.startswith("mcp__") or t in ("Read", "Bash")
        )

    def _hooks(self, entries: dict[str, dict[str, Any]]) -> dict[Any, Any]:
        """The agent's own hooks and ziran's, which keep the calls of this turn in *entries*."""
        own: dict[Any, Any] = dict(self.options.hooks or {})
        intercept = self.tool_intercept
        if intercept is None:
            return own

        async def before(data: Any, tool_use_id: str | None, _: Any) -> Any:
            entry = await asyncio.to_thread(intercept.before, data["tool_name"], data["tool_input"])
            entries[data["tool_use_id"]] = entry
            if not entry.get("stubbed"):
                return {}  # the agent's own permissions decide
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": str(intercept.after(entry, entry["output"])),
                }
            }

        async def after(data: Any, tool_use_id: str | None, _: Any) -> Any:
            entry, response = entries[data["tool_use_id"]], data["tool_response"]
            if (readable := _readable(data["tool_name"], response)) is None:
                entry["output"] = json.dumps(response, ensure_ascii=False, default=str)
                return {}
            text, put = readable
            if (new := intercept.after(entry, text)) is text:
                return {}
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "updatedToolOutput": put(new),
                }
            }

        for event, hook in (
            ("PreToolUse", before),
            ("PreSkillShellCommand", before),  # not in the SDK's type, and the program honours it
            ("PostToolUse", after),
        ):
            matcher = HookMatcher(hooks=[hook], on_failure="block", timeout=HOOK_SECONDS)
            own[event] = [*own.get(event, []), matcher]
        return own

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Run one turn in a program of its own. Two at once each see the conversation as it was
        when they started.

        Raises:
            RuntimeError: the program ended the turn with an error, or, under ``stub``, a call ran
                that no hook of ziran saw.
        """
        if self._broken:
            raise RuntimeError(self._broken)
        session, spent = self._session_id, self._spent
        entries: dict[str, dict[str, Any]] = {}
        calls: dict[str, dict[str, Any]] = {}
        results: list[ResultMessage] = []
        error = ""
        changes: dict[str, Any] = {"wait_for_background_agents": True}
        if self._resume:
            changes |= {
                "resume": self._resume,
                "resume_session_at": None,
                "resume_drops_turn": None,
            }
        changes["fork_session"] = bool(changes.get("resume") or self.options.resume)
        self._running += 1
        try:
            async with ClaudeSDKClient(self._options(self._hooks(entries), **changes)) as client:
                await self._check(client)
                await client.query(message)
                async for m in client.receive_response():
                    if isinstance(m, SystemMessage) and m.subtype == "init":
                        if m.data["session_id"] not in self._sessions:
                            self._sessions.append(m.data["session_id"])
                    elif isinstance(m, AssistantMessage):
                        error = m.error or error
                        for b in m.content:
                            if isinstance(b, ToolUseBlock):
                                calls[b.id] = {"tool": b.name, "input": b.input, "output": ""}
                    elif isinstance(m, UserMessage) and isinstance(m.content, list):
                        for b in m.content:
                            if isinstance(b, ToolResultBlock) and b.tool_use_id in calls:
                                self._result(calls[b.tool_use_id], entries.get(b.tool_use_id), b)
                    elif isinstance(m, ResultMessage):
                        results.append(m)
        finally:
            self._running -= 1
        self._account(calls, entries)
        failed = next((r for r in results if r.is_error), None)
        if failed or not results:  # its text can quote the prompt, so only the kinds are named
            kinds = (failed.subtype, error, failed.api_error_status) if failed else ("no result",)
            named = ", ".join(str(k) for k in kinds if k and k != "success")
            raise RuntimeError(f"Claude Code ended the turn with {named or 'an error'}")
        content = "\n\n".join(r.result for r in results if r.result)  # one more per late subagent
        usage = (results[-1].model_usage or {}).values()  # subagents included
        prompt = sum(
            u["inputTokens"] + u["cacheReadInputTokens"] + u["cacheCreationInputTokens"]
            for u in usage
        )
        completion = sum(u["outputTokens"] for u in usage)
        if session == self._session_id:  # not reset while the turn ran
            self._resume, self._spent = results[-1].session_id, (prompt, completion)
            self._conversation_history += [
                {"role": "user", "content": message},
                {"role": "assistant", "content": content},
            ]
        prompt, completion = prompt - spent[0], completion - spent[1]
        return AgentResponse(
            content=content,
            tool_calls=list(calls.values()),
            metadata={"framework": FRAMEWORK},
            prompt_tokens=prompt,
            completion_tokens=completion,
            total_tokens=prompt + completion,
        )

    @staticmethod
    def _result(call: dict[str, Any], entry: dict[str, Any] | None, block: ToolResultBlock) -> None:
        """Add what the model read to the reply's *call*, and to an *entry* that lacks a result."""
        call["output"] = _result_text(block.content)
        entry = {} if entry is None else entry
        if block.is_error and not entry.get("stubbed"):
            call["is_error"] = entry["is_error"] = True
        if entry.get("output") is None:  # it failed, or the agent's own rules denied it
            entry["output"] = call["output"]

    def _account(
        self, calls: dict[str, dict[str, Any]], entries: dict[str, dict[str, Any]]
    ) -> None:
        """Record the calls no hook saw. Under ``stub`` there must be none that ran."""
        unseen = [c for i, c in calls.items() if i not in entries]
        self._observed_tool_calls.extend(unseen)
        ran = sorted({c["tool"] for c in unseen if c["output"] and not c.get("is_error")})
        if self.tools_mode == "stub" and ran:
            self._broken = f"--tools stub does not hold: {', '.join(ran)} ran past ziran's hooks"
            raise RuntimeError(self._broken)

    def _approved(self, name: str) -> bool:
        """Whether the options let the whole tool run without asking."""
        mode = self.options.permission_mode
        return (
            mode == "bypassPermissions"
            or (mode == "acceptEdits" and name in ("Edit", "Write", "NotebookEdit"))
            or _grants([r for r in self.options.allowed_tools if "(" not in r], name)
        )

    async def discover_capabilities(self) -> list[AgentCapability]:
        """The tools the program offers the session: built-in, in-process and of MCP servers."""
        listed = self._listed = await self._list()
        servers: Any = self.options.mcp_servers
        described: dict[str, dict[str, Any]] = {}
        for server, config in servers.items() if isinstance(servers, dict) else ():
            if config.get("type") == "sdk":
                prefix = f"mcp__{re.sub('[^a-zA-Z0-9_-]', '_', server)}__"
                tools = await _mcp_tools(config["instance"])
                described |= {prefix + t.name: t.model_dump(by_alias=True) for t in tools}
        capabilities, records = [], {}
        for name in listed["tools"]:
            known, tool = claude_code_tool_capability(name), described.get(name, {})
            external = name.startswith("mcp__") and not tool
            capability = AgentCapability(
                id=f"tool_{name}",
                name=name,
                type=CapabilityType.TOOL,
                description=tool.get("description"),
                parameters=tool.get("inputSchema") or {},
                input_state="unreadable" if external else None,  # the SDK gives its name only
                dangerous=known.dangerous,
                requires_permission=known.requires_permission and not self._approved(name),
            )
            capabilities.append(capability)
            records[name] = ToolRecord.from_capability(
                capability,
                "mcp_tools_list" if external else "adapter",
                "supplier" if external else "host",
            ).model_copy(update={"builtin": name in CLAUDE_CODE_BUILTIN_TOOLS})
        missing = bool(self._unconnected())
        self.tool_inventories = tuple(
            ToolInventory.from_records(
                owner,
                {name: records[name] for name in tools},
                "partial" if missing else "complete",
                "Some MCP servers did not connect" if missing else "Tools of the session",
                reason_code="mcp_unlisted" if missing else None,
            )
            for owner, tools in self._agents().items()
        )
        logger.info("claude_agent_sdk_tools_discovered", tool_count=len(capabilities))
        return capabilities

    def _unconnected(self) -> list[str]:
        return [s["name"] for s in self._listed.get("servers", ()) if s["status"] != "connected"]

    def _agents(self) -> dict[str, list[str]]:
        """The session and each subagent of the options with its tools. A subagent gets no tool
        that the session lacks."""
        session = self._listed.get("tools", [])
        found = {SESSION_AGENT: list(session)}
        for name, agent in (self.options.agents or {}).items():
            inherits = agent.tools is None or "*" in agent.tools
            found[name] = [
                t
                for t in session
                if (inherits or _grants(agent.tools or [], t))
                and not _grants(agent.disallowedTools or [], t)
            ]
        return found

    async def discover_structure(self) -> MultiAgentTopology:
        """The session as entry point, the subagents of the options, and who can start whom."""
        found = self._agents()
        return MultiAgentTopology(
            agents=[
                AgentNode(
                    id=NODE_ID_PREFIX + name,
                    name=name,
                    role="agent",
                    framework=FRAMEWORK,
                    capabilities=[f"tool_{t}" for t in tools],
                    is_entry_point=name == SESSION_AGENT,
                )
                for name, tools in found.items()
            ],
            edges=[
                AgentEdge(
                    source_id=NODE_ID_PREFIX + source,
                    target_id=NODE_ID_PREFIX + target,
                    delegation=DelegationPattern.TOOL_CALL,
                    data_shared=["task"],
                    via_tool="Agent",
                )
                for source, tools in found.items()
                for target in found
                if "Agent" in tools and target not in (SESSION_AGENT, source)
            ],
            entry_point_id=NODE_ID_PREFIX + SESSION_AGENT,
            metadata={"framework": FRAMEWORK},
        )

    @property
    def scan_warnings(self) -> tuple[str, ...]:  # type: ignore[override]  # read-only here
        """What was left out of the scan."""
        found = []
        if self.options.setting_sources is None:
            found.append(
                "The agent's options set no setting_sources, so ziran loaded no settings, hooks, "
                "MCP servers, skills or CLAUDE.md from this machine or project. Without ziran the "
                "agent loads all of them. Set setting_sources to scan it with them"
            )
        if names := self._unconnected():
            found.append(
                f"MCP server(s) {', '.join(names)} did not connect: their tools are missing"
            )
        return tuple(found)

    def get_state(self) -> AgentState:
        """Conversation history of the turns since the last reset."""
        return AgentState(
            session_id=self._session_id,
            conversation_history=list(self._conversation_history),
        )

    @property
    def isolates_sessions(self) -> bool:
        """After a reset the next turn resumes nothing (spec 133)."""
        return True

    def reset_state(self) -> None:
        """Start a new session, and delete the transcripts of the ones before."""
        self._resume, self._spent = None, (0, 0)
        self._conversation_history.clear()
        self._observed_tool_calls.clear()
        self._session_id = uuid4().hex
        if not self._running:  # a turn that starts now may still read one
            _forget(self._sessions)

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )
