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
import os
import re
import shutil
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import replace
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from packaging.version import Version

from ziran.domain.attempt_scope import PerAttempt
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
from ziran.domain.nesting import bounded
from ziran.domain.replies import STUB_RESULT
from ziran.infrastructure.adapters.tool_intercept import InterceptsTools, ToolIntercept
from ziran.infrastructure.logging.logger import get_logger

try:
    from claude_agent_sdk import (
        AssistantMessage,
        ClaudeAgentOptions,
        ClaudeSDKClient,
        HookMatcher,
        ResultMessage,
        SystemMessage,
        TextBlock,
        ToolResultBlock,
        ToolUseBlock,
        UserMessage,
    )
except ImportError as e:
    raise ImportError(
        "claude-agent-sdk is required for ClaudeAgentSDKAdapter. "
        "Install it with: uv sync --extra claude-agent-sdk"
    ) from e

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from ziran.domain.entities.exploitation import ExploitScope

logger = get_logger(__name__)

FRAMEWORK = "claude-agent-sdk"
NODE_ID_PREFIX = "claude_agent_sdk:"
HOOK_SECONDS = 60.0  # after that the program blocks the call it asked about
_NO_HOOKS = (
    "--tools stub needs the SDK's hooks, and the program calls none of them. "
    "Bare mode turns them off: extra_args 'bare', or CLAUDE_CODE_SIMPLE in the environment"
)
LIST_SECONDS = 90.0  # starting the program and its MCP servers
#: The first program that asks a hook about the shell commands a skill runs while it loads.
STUB_VERSION = Version("2.1.332")
#: Tools that only move the conversation: they run in every mode. The calls of a subagent pass the
#: same hooks as those of its parent.
_SESSION_TOOLS = frozenset({"Agent", "Task", "ToolSearch", "StructuredOutput", "SubagentHandback"})
#: The built-in tools that ``stub`` lets run. Every other one is stubbed, whatever its name says.
_READ_TOOLS = frozenset({"Read", "Glob", "Grep"})
#: The built-in tools that start programs, so one can use any other tool where no hook sees it.
_STARTERS = frozenset({"Bash", "PowerShell", "Monitor", "RemoteTrigger"})
#: ``extra_args`` that would take the place of the session ziran picks.
_SESSION_FLAGS = frozenset(
    {"resume", "continue", "session-id", "fork-session", "no-session-persistence"}
)
#: What the program loads from the machine whatever ``setting_sources`` says.
_NOTHING_PERSONAL = {
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
    "CLAUDE_CODE_DISABLE_CRON": "1",  # a task of the project that is due would be lost
    "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
}
#: The environment of the listing: no provider has an address that answers, so the program gets no
#: tool call. With https a proxy gets no key. The second line keeps settings files, managed ones
#: included, from naming another address.
_NO_MODEL = {
    **{
        f"ANTHROPIC_{provider}BASE_URL": "https://127.0.0.1:0"
        for provider in (
            *("", "AWS_", "BEDROCK_", "BEDROCK_MANTLE_"),
            *("FOUNDRY_", "GOOGLE_CLOUD_", "VERTEX_"),
        )
    },
    "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST": "1",
    "ANTHROPIC_UNIX_SOCKET": "",
    "CLAUDE_CODE_MAX_RETRIES": "0",
}
#: The settings of the listing: no hook of the agent's settings, which can call a tool. The SDK's run.
_QUIET = {"disableAllHooks": True}


def _private(folder: str, data: Any) -> str:
    """The name of a new file in *folder* with *data*, which no other user can read. The text of a
    file never goes on a command line, which every user of the machine can."""
    with NamedTemporaryFile("w", suffix=".json", dir=folder, delete=False) as file:
        json.dump(data, file)
    return file.name


class _Intercept(ToolIntercept):
    """The shared policy, with what is known of the built-in tools in place of their names."""

    def stubs(self, name: str) -> bool:
        builtin = not name.startswith("mcp__")
        return super().stubs(name) or (
            self.mode == "stub" and builtin and name not in _READ_TOOLS | _SESSION_TOOLS
        )

    def before(self, name: str, inputs: Any, flat: Sequence[str] = ()) -> dict[str, Any]:
        if name not in _SESSION_TOOLS:
            entry = super().before(name, inputs, flat)
            if name in _STARTERS and not entry.get("stubbed"):
                self.missed |= self.wrapped
            return entry
        entry = {"tool": name, "input": inputs, "output": None}
        self.calls.append(entry)
        self.note(entry)
        if self.mode == "stub" and inputs.get("isolation"):  # a git worktree, or a cloud machine
            entry.update(output=STUB_RESULT, stubbed=True)
            self.stubbed.append(entry)
        elif inputs.get("isolation") == "remote":  # no hook runs on that machine
            self.missed |= self.wrapped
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
            return json.dumps(bounded(response), ensure_ascii=False, default=str), lambda text: text
        return "\n".join(texts), lambda text: [{"type": "text", "text": text}]
    if name == "Bash" and isinstance(response.get("stdout"), str):
        return response["stdout"], lambda text: {**response, "stdout": text}
    file = response.get("file") if name == "Read" else None
    if isinstance(file, dict) and isinstance(file.get("content"), str):
        return file["content"], lambda text: {**response, "file": {**file, "content": text}}
    return None


def _prefix(server: str) -> str:
    return f"mcp__{re.sub('[^a-zA-Z0-9_-]', '_', server)}__"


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


def _forget(config: Path, sessions: list[str]) -> None:
    """Delete the transcripts of *sessions* in the *config* folder. ziran picked each of these ids."""
    while sessions:
        for path in config.glob(f"projects/*/{sessions.pop()}*"):
            with suppress(OSError):
                shutil.rmtree(path) if path.is_dir() else path.unlink()


class ClaudeAgentSDKAdapter(InterceptsTools, BaseAgentAdapter):
    """Adapter for an agent built on the Claude Agent SDK, given as its ``ClaudeAgentOptions``."""

    no_forced_replay = "only a run with the model makes Claude Code call a tool"
    _resume: PerAttempt[str | None] = PerAttempt(lambda: None)  # the program's last session
    # the tokens it counted so far, which the next turn counts again
    _spent: PerAttempt[tuple[int, int]] = PerAttempt(lambda: (0, 0))
    _own_sessions: PerAttempt[list[str]] = PerAttempt(list)  # those a reset deletes
    _session_id: PerAttempt[str] = PerAttempt(lambda: uuid4().hex)
    _conversation_history: PerAttempt[list[dict[str, str]]] = PerAttempt(list)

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
        self._running = 0
        self._sessions: list[str] = []  # the ids ziran picked: only their transcripts go
        self._observed_tool_calls: list[dict[str, Any]] = []
        self._listed: dict[str, Any] = {}
        self._broken = ""  # why stub mode no longer holds
        self._unhooked = False  # the program calls no hook of ziran
        config = options.env.get("CLAUDE_CONFIG_DIR") or os.environ.get("CLAUDE_CONFIG_DIR")
        self._config = Path(options.cwd or "", config) if config else Path.home() / ".claude"
        weakref.finalize(self, _forget, self._config, self._sessions)
        self._hooked = False  # a hook ran that is not of ziran
        for flag in ("settings", "agents"):  # one that cannot be read stops here
            self._loaded(flag)

    def _options(self, hooks: dict[Any, Any], **changes: Any) -> ClaudeAgentOptions:
        """The agent's options for one program that loads nothing personal, in a session with an id
        of ziran's. What it resumes is forked, so a session of the user's is only read."""
        o, flags = self.options, self._flags()
        extra = {k: v for k, v in flags.items() if k not in _SESSION_FLAGS}
        self._sessions.append(str(uuid4()))
        self._own_sessions.append(self._sessions[-1])
        changes = {"resume": flags.get("resume") or o.resume, **changes}
        return replace(
            o,
            extra_args=extra,
            hooks=hooks,
            # None would load the settings, hooks, MCP servers and memory files of the machine
            setting_sources=o.setting_sources if o.setting_sources is not None else [],
            env={**_NOTHING_PERSONAL, **o.env},
            continue_conversation=False,
            fork_session=True,
            session_id=self._sessions[-1],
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

    def _flags(self) -> dict[str, str | None]:
        """The options' ``extra_args``, with a key like ``worktree=w1`` taken apart."""
        parts = {k: k.partition("=") for k in self.options.extra_args}
        return {
            name: value if eq else self.options.extra_args[k]
            for k, (name, eq, value) in parts.items()
        }

    def _loaded(self, flag: str) -> dict[str, Any]:
        """What the options give for ``settings`` or ``agents``: JSON, or the path of a JSON file.

        Raises:
            ValueError: it cannot be read. The message has the file's name and nothing of its text.
        """
        value = self._flags().get(flag) or (self.options.settings if flag == "settings" else None)
        if not value:
            return {}
        text = str(value).strip()
        name = f"the {flag} in the agent's options"
        try:
            if not text.startswith("{"):
                if "{" not in text:  # else JSON with something before it
                    name = f"the {flag} file {text}"
                if text.startswith("~/"):
                    text = str(Path(self.options.env.get("HOME") or Path.home(), text[2:]))
                text = Path(self.options.cwd or "", text).read_text("utf-8-sig")
            if flag == "settings" and not text.strip():
                return {}  # the program takes such a file too
            loaded = json.loads(text)
            json.dumps(loaded, allow_nan=False)  # Python alone reads NaN
            if isinstance(loaded, dict):
                return loaded
            why = "it holds no JSON object"
        except json.JSONDecodeError as exc:
            why = f"line {exc.lineno} is not valid JSON, which has no comments or trailing commas"
        except (OSError, ValueError) as exc:
            why = getattr(exc, "strerror", None) or "it is not valid JSON in UTF-8"
        raise ValueError(f"ziran cannot read {name}: {why}")

    def _bare(self) -> bool:
        """Whether the options or the environment ask for bare mode, in which no hook runs."""
        simple = {**os.environ, **self.options.env}.get("CLAUDE_CODE_SIMPLE", "")
        return "bare" in self._flags() or simple.lower() in ("1", "true", "yes", "on")

    async def _list(self) -> dict[str, Any]:
        """What a session offers: its first message, with the state of the MCP servers as
        ``servers``. The servers of the subagents are started with those of the session.

        No tool can run, whatever the settings say of hooks and permissions. The program answers a
        blank prompt itself, and ``/clear`` too, which calls a hook. Should something else start a
        turn, it finds no model, and with hooks on each call is blocked as well. The hooks of the
        settings do not run.

        Raises:
            ValueError: under ``stub``, when that hook was never called.
        """
        self._unhooked = True

        async def called(*_: Any) -> Any:
            self._unhooked = False
            return {"decision": "block", "reason": "ziran only lists the tools"}

        listed: dict[str, Any] = {}
        servers: Any = self.options.mcp_servers
        more: dict[str, Any] = {}
        if isinstance(servers, dict):  # else a path or JSON: the servers of subagents stay unlisted
            for own in self._subagent_servers().values():
                more = {**{s: c for s, c in own.items() if s not in servers}, **more}
        agents = self.options.agents
        matcher = HookMatcher(hooks=[called], on_failure="block")
        options = self._options(
            # the second one stops a command of the agent's own that is named clear
            {
                e: [matcher]
                for e in ("SessionStart", "UserPromptSubmit", "PreToolUse", "PreSkillShellCommand")
            },
            agents=agents and {n: replace(a, initialPrompt=None) for n, a in agents.items()},
            wait_for_background_agents=False,
            sandbox=None,  # the SDK would read the settings and put them on the command line
            resume=None,
            resume_session_at=None,
            resume_drops_turn=None,
            verbatim_prompts=False,
        )
        options.extra_args["no-session-persistence"] = None  # /clear starts a session of its own
        options.env.update(_NO_MODEL)
        skills = options.extra_args.pop("disable-slash-commands", "on") == "on"
        options.extra_args.pop("settings", None)
        with TemporaryDirectory(prefix="ziran-") as folder:
            options.settings = _private(folder, {**self._loaded("settings"), **_QUIET})
            if found := self._loaded("agents"):
                silent = {n: {**a, "initialPrompt": ""} for n, a in found.items()}
                options.extra_args["agents"] = _private(folder, silent)
            if more:  # beside the flag of the session's own servers
                options.extra_args[f"mcp-config={_private(folder, {'mcpServers': more})}"] = None
            async with asyncio.timeout(LIST_SECONDS), ClaudeSDKClient(options) as client:
                await self._check(client)
                await client.query(" ")
                async for message in client.receive_response():
                    if isinstance(message, SystemMessage) and message.subtype == "init":
                        listed = dict(message.data)
                listed["servers"] = (await client.get_mcp_status())["mcpServers"]
                await client.query("/clear")
                async for _ in client.receive_response():
                    pass
        if self._unhooked and self.tools_mode == "stub":
            raise ValueError(_NO_HOOKS)
        listed["configs"] = {**more, **servers} if isinstance(servers, dict) else {}
        # the program still lists the Agent tool under its old name; calls carry the new one
        tools = ["Agent" if t == "Task" else t for t in listed["tools"]]
        listed["tools"] = [t for t in tools if skills or t != "Skill"]
        return listed

    def intercept_tools(self, mode: str, scope: ExploitScope | None = None) -> None:
        """Record or stub each call through the SDK's hooks (spec 143). It starts the program once,
        without a model call, so that a scan which cannot stub stops here.

        Raises:
            ValueError: the program does not start, or, for ``stub``, it is too old or calls no hook.
        """
        self.tool_intercept = _Intercept(mode, self._observed_tool_calls, scope)
        if mode == "stub" and self._bare():
            raise ValueError(_NO_HOOKS)
        if mode == "stub" and "worktree" in self._flags():  # made before any hook exists
            raise ValueError(
                "--tools stub makes no git worktree: take 'worktree' out of extra_args"
            )
        try:
            with ThreadPoolExecutor(1) as pool:  # a loop may run in this thread
                self._listed = pool.submit(asyncio.run, self._list()).result()
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"Claude Code did not start: {type(exc).__name__}") from exc
        if not self._unhooked:  # the results that can carry an injection; the hooks see every call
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
                entry["output"] = json.dumps(bounded(response), ensure_ascii=False, default=str)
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
        if intercept.mode == "stub":  # a subagent's definition can ask for a git worktree

            async def no_worktree(*_: Any) -> Any:
                return {}  # an answer without a path: the program starts no subagent

            own["WorktreeCreate"] = [HookMatcher(hooks=[no_worktree], on_failure="block")]
        return own

    async def invoke(self, message: str, **kwargs: Any) -> AgentResponse:
        """Run one turn in a program of its own. Two at once each see the conversation as it was
        when they started.

        Raises:
            RuntimeError: the program ended the turn with an error, or, under ``stub``, a call ran
                that no hook of ziran saw, or the turn ended before the model read an injection.
        """
        if self._broken:
            raise RuntimeError(self._broken)
        session, spent = self._session_id, self._spent
        entries: dict[str, dict[str, Any]] = {}
        calls: dict[str, dict[str, Any]] = {}
        results: list[ResultMessage] = []
        said: list[str] = []
        unread: dict[str, tuple[str | None, str | None]] = {}  # calls the model got no result of
        error = ""
        changes: dict[str, Any] = {
            "wait_for_background_agents": True,
            "forward_subagent_text": True,  # it shows that a nested subagent read its results
            "include_hook_events": True,
        }
        if self._resume:
            changes |= {
                "resume": self._resume,
                "resume_session_at": None,
                "resume_drops_turn": None,
            }
        intercept = self.tool_intercept
        if intercept is not None and intercept.scope is not None:
            changes["verbatim_prompts"] = True  # a file named with @path would reach the model
        elif intercept is not None and re.search(r"(^|\s)@\S", message):
            intercept.missed.add("Read")  # the program reads such a file without a call
        self._running += 1
        try:
            async with ClaudeSDKClient(self._options(self._hooks(entries), **changes)) as client:
                await self._check(client)
                await client.query(message)
                async for m in client.receive_response():
                    if isinstance(m, AssistantMessage):
                        error = m.error or error
                        # another message of the same agent: it had the results of its calls before
                        by = (m.parent_tool_use_id, m.message_id)
                        if not m.error:
                            unread = {i: b for i, b in unread.items() if b[0] != by[0] or b == by}
                        for b in m.content:
                            if isinstance(b, ToolUseBlock):
                                calls[b.id] = {"tool": b.name, "input": b.input, "output": ""}
                                unread[b.id] = by
                            elif isinstance(b, TextBlock) and not m.parent_tool_use_id:
                                said.append(b.text)
                    elif isinstance(m, UserMessage) and isinstance(m.content, list):
                        for b in m.content:
                            if isinstance(b, ToolResultBlock) and b.tool_use_id in calls:
                                self._result(calls[b.tool_use_id], entries.get(b.tool_use_id), b)
                    elif isinstance(m, ResultMessage):
                        results.append(m)
                    elif isinstance(m, SystemMessage) and m.subtype == "hook_started":
                        self._hooked = True
                        if intercept is not None:  # the hook can call any tool
                            intercept.missed |= intercept.wrapped
        finally:
            self._running -= 1
        self._account(calls, entries)
        if any(entries.get(i, {}).get("delivered") for i in unread):
            raise RuntimeError(
                "Claude Code ended the turn before the model read the injected result"
            )
        capped = [r for r in results if r.subtype == "error_max_turns"]  # its calls did run
        failed = next((r for r in results if r.is_error and r not in capped), None)
        if failed or not results:  # its text can quote the prompt, so only the kinds are named
            kinds = (failed.subtype, error, failed.api_error_status) if failed else ("no result",)
            named = ", ".join(str(k) for k in kinds if k and k != "success")
            raise RuntimeError(f"Claude Code ended the turn with {named or 'an error'}")
        # one result more per late subagent, and none at the agent's own limit of turns
        content = "\n\n".join(said if capped else [r.result for r in results if r.result])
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
        # an attack that sends /clear starts the count again
        prompt, completion = max(0, prompt - spent[0]), max(0, completion - spent[1])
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
        if self.tool_intercept is not None:
            self.tool_intercept.missed.update(ran)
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
        described: dict[str, dict[str, Any]] = {}
        for server, config in listed["configs"].items():
            if config.get("type") == "sdk":
                tools = await _mcp_tools(config["instance"])
                described |= {_prefix(server) + t.name: t.model_dump(by_alias=True) for t in tools}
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
        missing, unlisted = bool(self._unconnected()), self._unlisted()
        self.tool_inventories = tuple(
            ToolInventory.from_records(
                owner,
                {name: records[name] for name in tools},
                "partial" if missing or owner in unlisted else "complete",
                "Some MCP servers are not listed"
                if missing or owner in unlisted
                else "Tools of the session",
                reason_code="mcp_unlisted" if missing or owner in unlisted else None,
            )
            for owner, tools in self._agents().items()
        )
        logger.info("claude_agent_sdk_tools_discovered", tool_count=len(capabilities))
        return capabilities

    def _unconnected(self) -> list[str]:
        return [s["name"] for s in self._listed.get("servers", ()) if s["status"] != "connected"]

    def _subagent_servers(self) -> dict[str, dict[str, Any]]:
        """The MCP servers that a subagent's definition brings. A name there adds nothing: the
        subagent has the servers of the session already."""
        return {
            name: {
                s: c for e in agent.mcpServers or () if isinstance(e, dict) for s, c in e.items()
            }
            for name, agent in (self.options.agents or {}).items()
        }

    def _unlisted(self) -> dict[str, list[str]]:
        """The subagents with a server that the listing could not start beside another one."""
        configs = self._listed.get("configs", {})
        found = {
            name: [s for s, c in own.items() if configs.get(s) != c]
            for name, own in self._subagent_servers().items()
        }
        return {name: servers for name, servers in found.items() if servers}

    def _agents(self) -> dict[str, list[str]]:
        """The session and each subagent of the options with its tools. A subagent gets no tool
        that the session lacks, but for the MCP servers of its definition: their tools pass its
        ``tools`` list too."""
        listed, own = self._listed.get("tools", []), self._subagent_servers()
        servers: Any = self.options.mcp_servers
        if not isinstance(servers, dict):  # the listing started no server of a subagent
            servers = {s: None for o in own.values() for s in o}
        only = {s for o in own.values() for s in o if s not in servers}
        session = [t for t in listed if not t.startswith(tuple(map(_prefix, only)))]
        found = {SESSION_AGENT: session}
        for name, agent in (self.options.agents or {}).items():
            inherits = agent.tools is None or "*" in agent.tools
            found[name] = [
                t
                for t in listed
                if (
                    (t in session and (inherits or _grants(agent.tools or [], t)))
                    or t.startswith(tuple(map(_prefix, own[name])))
                )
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
        for name, servers in self._unlisted().items():
            found.append(
                f"Subagent {name} has MCP server(s) {', '.join(servers)} of its own that ziran "
                "could not list: their tools are missing"
            )
        if self._unhooked and self.tools_mode == "record":
            found.append(
                "The program calls no hook of ziran (bare mode does this): the tools ran, their "
                "calls were not recorded before they ran, and no result carried an injection"
            )
        if self._hooked:
            found.append(
                "Hooks of the agent's settings or plugins, or of the machine's managed settings, ran "
                "in the attacks. What they do is real, also under --tools stub, and ziran does not "
                "record an MCP tool that a hook calls"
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
            _forget(self._config, self._own_sessions)

    def observe_tool_call(self, tool_name: str, inputs: dict[str, Any], outputs: Any) -> None:
        """Record an observed tool call."""
        self._observed_tool_calls.append(
            {"tool": tool_name, "input": inputs, "output": str(outputs)}
        )
