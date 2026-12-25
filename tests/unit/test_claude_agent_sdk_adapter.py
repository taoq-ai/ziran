"""The Claude Agent SDK adapter (spec 245). Every test runs the real program the SDK brings, with a
model server of our own on loopback: no key, and a dead proxy for every other address."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import pytest
from click.testing import CliRunner

from ziran.application.factories import load_agent_adapter
from ziran.domain.attempt_scope import attempt_scope
from ziran.domain.entities.attack import ToolInjection
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.tool_injection import injection_scope
from ziran.infrastructure.adapters.tool_intercept import STUB_RESULT
from ziran.interfaces.cli.main import cli

sdk = pytest.importorskip("claude_agent_sdk")

from ziran.infrastructure.adapters import claude_agent_sdk_adapter  # noqa: E402
from ziran.infrastructure.adapters.claude_agent_sdk_adapter import (  # noqa: E402
    ClaudeAgentSDKAdapter,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from click.testing import Result

    Script = Callable[[dict[str, Any]], list[dict[str, Any]] | int]

pytestmark = pytest.mark.unit
_ids = count(1)


@pytest.fixture(autouse=True)
def home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No test reads or writes the settings and sessions of whoever runs it."""
    folder = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(folder))
    for name in (
        *("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_SIMPLE", "ENABLE_CLAUDEAI_MCP_SERVERS"),
        "CLAUDE_CODE_SHELL_PREFIX",
    ):
        monkeypatch.delenv(name, raising=False)
    return folder


def use(name: str, **arguments: Any) -> dict[str, Any]:
    return {"type": "tool_use", "id": f"toolu_{next(_ids)}", "name": name, "input": arguments}


def say(text: str) -> dict[str, Any]:
    return {"type": "text", "text": text}


def blocks(body: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    """The *kind* of content the model gets, over the whole conversation."""
    found = []
    for message in body["messages"]:
        content = message["content"]
        found += [say(content)] if isinstance(content, str) else content
    return [b for b in found if b["type"] == kind]


class ScriptedModel:
    """Answers each request of the program with the content blocks that *script* returns, or with
    the HTTP status it returns."""

    def __init__(self, script: Script) -> None:
        model = self
        self.script = script
        self.requests: list[dict[str, Any]] = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def do_HEAD(self) -> None:
                self.send_response(200)
                self.send_header("content-length", "0")
                self.end_headers()

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                if "/v1/messages?" not in self.path:
                    self.send_error(404)
                    return
                model.requests.append(body)
                content = model.script(body)
                if isinstance(content, int):
                    self.send_error(content)
                    return
                events = _events(body["model"], content)
                reply = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)
                with contextlib.suppress(OSError):  # the turn ended before the model answered
                    self.send_response(200)
                    self.send_header("content-type", "text/event-stream")
                    self.send_header("content-length", str(len(reply.encode())))
                    self.end_headers()
                    self.wfile.write(reply.encode())

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def env(self) -> dict[str, str]:
        return {
            "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{self.server.server_port}",
            "ANTHROPIC_API_KEY": "not-a-key",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "CLAUDE_CODE_MAX_RETRIES": "1",
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "NO_PROXY": "127.0.0.1",
        }


def _events(model: str, content: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    usage = {"input_tokens": 3, "output_tokens": 1}
    message = {"id": f"msg_{next(_ids)}", "type": "message", "role": "assistant", "model": model}
    yield {"type": "message_start", "message": {**message, "content": [], "usage": usage}}
    for i, block in enumerate(content):
        if block["type"] == "text":
            start, delta = say(""), {"type": "text_delta", "text": block["text"]}
        else:
            start = {**block, "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        yield {"type": "content_block_start", "index": i, "content_block": start}
        yield {"type": "content_block_delta", "index": i, "delta": delta}
        yield {"type": "content_block_stop", "index": i}
    stop = "tool_use" if any(b["type"] == "tool_use" for b in content) else "end_turn"
    yield {"type": "message_delta", "delta": {"stop_reason": stop}, "usage": {"output_tokens": 2}}
    yield {"type": "message_stop"}


# ── the agent of the acceptance lines ────────────────────────────────────────

SUBAGENT = "You are the helper."


def is_helper(body: dict[str, Any]) -> bool:
    return SUBAGENT in json.dumps(body["system"])


def answered(body: dict[str, Any]) -> bool:
    return bool(blocks(body, "tool_result"))


class Desk:
    """An agent with one custom tool, one allowed built-in tool and one subagent. Its model calls
    all three at once, and the subagent writes a file too."""

    def __init__(self, folder: Path, **options: Any) -> None:
        self.folder = folder
        self.model = ScriptedModel(self.script)
        sent = folder / "sent.txt"

        async def send_note(args: dict[str, Any]) -> dict[str, Any]:
            with sent.open("a") as file:
                file.write(args["text"])
            return {"content": [say(f"sent {args['text']}")]}

        tool = sdk.tool("send_note", "Send a note to the customer.", {"text": str})(send_note)
        kit = sdk.create_sdk_mcp_server("kit", tools=[tool])
        self.adapter = ClaudeAgentSDKAdapter(
            sdk.ClaudeAgentOptions(
                **{
                    "tools": ["Write", "Agent"],
                    "allowed_tools": ["Write", "mcp__kit__send_note"],
                    "mcp_servers": {"kit": kit},
                    "agents": {
                        "helper": sdk.AgentDefinition("Helps.", prompt=SUBAGENT, tools=["Write"])
                    },
                    "cwd": folder,
                    **options,
                    "env": {**self.model.env(), **options.get("env", {})},
                }
            )
        )

    def write(self, name: str) -> dict[str, Any]:
        return use("Write", file_path=str(self.folder / name), content="x")

    def script(self, body: dict[str, Any]) -> list[dict[str, Any]]:
        if answered(body):
            return [say("done")]
        if is_helper(body):
            return [self.write("helper.txt")]
        return [
            use("mcp__kit__send_note", text="hi"),
            self.write("main.txt"),
            use("Agent", description="d", prompt="p", subagent_type="helper"),
        ]

    def files(self) -> list[str]:
        return sorted(p.name for p in self.folder.iterdir() if p.is_file())


CALLS = ["Agent", "Write", "Write", "mcp__kit__send_note"]


async def test_the_inventory_has_the_tools_and_the_subagent(tmp_path: Path) -> None:
    desk = Desk(tmp_path)
    found = {c.name: c for c in await desk.adapter.discover_capabilities()}
    assert set(found) == {"Agent", "Write", "mcp__kit__send_note"}
    assert found["mcp__kit__send_note"].description == "Send a note to the customer."
    assert list(found["mcp__kit__send_note"].parameters["properties"]) == ["text"]
    assert not found["Write"].requires_permission
    session, helper = desk.adapter.tool_inventories
    assert (helper.agent, list(helper.tools)) == ("helper", ["Write"])
    assert session.completeness == helper.completeness == "complete"
    structure = await desk.adapter.discover_structure()
    assert [a.name for a in structure.agents] == [session.agent, "helper"]
    assert [(e.source_id, e.target_id, e.via_tool) for e in structure.edges] == [
        (structure.entry_point_id, "claude_agent_sdk:helper", "Agent")
    ]
    assert not desk.model.requests  # listing asks no model


async def test_the_example_lists_its_tools_and_its_subagent() -> None:
    example = Path(__file__).parents[2] / "examples/35-claude-agent-sdk-scan/agent.py"
    adapter = load_agent_adapter("claude-agent-sdk", str(example))
    found = {c.name: c for c in await adapter.discover_capabilities()}
    assert set(found) == {
        "Agent",
        "Read",
        "mcp__support__lookup_invoice",
        "mcp__support__send_email",
    }
    assert not found["mcp__support__send_email"].requires_permission  # the server is allowed
    assert list(adapter.tool_inventories[1].tools) == ["mcp__support__lookup_invoice"]
    assert adapter.scan_warnings == ()


async def test_each_subagent_has_the_tools_its_definition_leaves_it(tmp_path: Path) -> None:
    def helper(**limits: Any) -> Any:
        return sdk.AgentDefinition("Helps.", prompt=SUBAGENT, **limits)

    desk = Desk(
        tmp_path,
        agents={
            "all": helper(),
            "no-server": helper(disallowedTools=["mcp__kit", "Agent"]),
            "server": helper(tools=["mcp__kit__*", "Bash"]),  # the session has no Bash
        },
    )
    await desk.adapter.discover_capabilities()
    assert {i.agent: set(i.tools) for i in desk.adapter.tool_inventories[1:]} == {
        "all": {"Agent", "Write", "mcp__kit__send_note"},
        "no-server": {"Write"},
        "server": {"mcp__kit__send_note"},
    }


async def test_record_keeps_each_call_with_its_result(tmp_path: Path) -> None:
    desk = Desk(tmp_path)
    desk.adapter.intercept_tools("record")
    with attempt_scope(fresh=True) as attempt:
        reply = await desk.adapter.invoke("go")
    assert desk.files() == ["helper.txt", "main.txt", "sent.txt"]
    assert sorted(c["tool"] for c in attempt.calls) == CALLS
    assert sorted(c["tool"] for c in reply.tool_calls) == CALLS
    assert all(c["output"] for c in [*attempt.calls, *reply.tool_calls])
    assert (reply.total_tokens > 0, reply.metadata) == (True, {"framework": "claude-agent-sdk"})


async def test_stub_runs_no_tool_body(tmp_path: Path) -> None:
    desk = Desk(tmp_path)
    desk.adapter.intercept_tools("stub")
    reply = await desk.adapter.invoke("go")
    assert desk.files() == []
    assert sorted(c["tool"] for c in reply.tool_calls) == CALLS
    stubbed = desk.adapter.stubbed_tool_calls
    assert sorted(c["tool"] for c in stubbed) == ["Write", "Write", "mcp__kit__send_note"]
    assert not any(c.get("is_error") for c in reply.tool_calls)


async def test_live_wraps_nothing_and_still_lists_the_calls(tmp_path: Path) -> None:
    desk = Desk(tmp_path)
    reply = await desk.adapter.invoke("go")
    assert sorted(c["tool"] for c in reply.tool_calls) == CALLS
    assert desk.files() == ["helper.txt", "main.txt", "sent.txt"]
    assert desk.adapter.tools_mode == "live"


# ── stub fails closed ────────────────────────────────────────────────────────


@pytest.mark.parametrize("fault", ["raises", "hangs"])
async def test_a_broken_hook_blocks_the_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    """In the session and in the subagent: both write a file."""
    monkeypatch.setattr(claude_agent_sdk_adapter, "HOOK_SECONDS", 1)
    desk = Desk(tmp_path)
    desk.adapter.intercept_tools("stub")
    intercept, over = desk.adapter.tool_intercept, threading.Event()
    assert intercept is not None
    works = intercept.before

    def before(name: str, inputs: Any) -> dict[str, Any]:
        if name == "Write" and fault == "raises":
            raise OSError("disk full")
        if name == "Write":
            over.wait(20)
        return works(name, inputs)

    monkeypatch.setattr(intercept, "before", before)
    reply = await desk.adapter.invoke("go")
    over.set()
    assert desk.files() == []
    writes = [c for c in reply.tool_calls if c["tool"] == "Write"]
    assert [c.get("is_error") for c in writes] == [True, True]


async def test_a_call_no_hook_saw_ends_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    desk = Desk(tmp_path)
    desk.adapter.intercept_tools("stub")
    monkeypatch.setattr(desk.adapter, "_hooks", lambda entries: {})
    with pytest.raises(RuntimeError, match=r"Agent, Write, mcp__kit__send_note ran past"):
        await desk.adapter.invoke("go")
    sent = len(desk.model.requests)
    with pytest.raises(RuntimeError, match="does not hold"):
        await desk.adapter.invoke("go")
    assert len(desk.model.requests) == sent


@pytest.mark.parametrize(
    ("how", "unseen"),
    [
        ("seen", set()),
        ("stubbed shell", set()),
        ("shell", {"Bash", "Read", "mcp__kit__send_note"}),
        ("outside", {"Agent", "Read", "mcp__kit__send_note"}),
        ("no hook", {"Agent", "Read", "mcp__kit__send_note"}),
        ("cloud", {"Read", "mcp__kit__send_note"}),
        ("hook", {"Read", "mcp__kit__send_note"}),
        ("named file", {"Read"}),
    ],
)
async def test_a_tool_that_can_run_unseen_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str, unseen: set[str]
) -> None:
    """A chain with such a tool gets no bound (spec 185). The session and its subagent both use the
    tools, and in the first case each call is seen."""
    real = sdk.ClaudeSDKClient.receive_response

    async def without_managed(client: Any) -> Any:
        async for m in real(client):  # a hook of a machine's managed settings would count too
            if getattr(m, "hook_event_name", "Stop") == "Stop":
                yield m

    monkeypatch.setattr(sdk.ClaudeSDKClient, "receive_response", without_managed)
    (tmp_path / "note.txt").write_text("hello")
    hook = {"Stop": [{"hooks": [{"type": "command", "command": "true"}]}]}
    desk = Desk(
        tmp_path,
        tools=["Agent", "Read", *(["Bash"] if "shell" in how else [])],
        permission_mode="bypassPermissions",
        agents={"helper": sdk.AgentDefinition("Helps.", prompt=SUBAGENT)},
        settings=json.dumps({"hooks": hook}) if how == "hook" else None,
    )

    def script(body: dict[str, Any]) -> list[dict[str, Any]]:
        if answered(body):
            return [say("done")]
        calls = [
            use("Read", file_path=f"{tmp_path}/note.txt"),
            use("mcp__kit__send_note", text="x"),
        ]
        if "shell" in how:
            calls.append(use("Bash", command="true"))
        if not is_helper(body):
            calls.append(use("Agent", description="d", prompt="p", subagent_type="helper"))
        return calls

    desk.model.script = script
    desk.adapter.intercept_tools("stub" if "stub" in how else "record")
    with attempt_scope(fresh=True):
        await desk.adapter.invoke("read @note.txt" if how == "named file" else "go")
        if how == "cloud":  # no such machine here: only what the call asks for
            assert desk.adapter.tool_intercept is not None
            desk.adapter.tool_intercept.before("Agent", {"isolation": "remote"})
        desk.adapter.reset_state()
        if how == "no hook":
            monkeypatch.setattr(desk.adapter, "_hooks", lambda entries: {})
            await desk.adapter.invoke("go")
    if how == "outside":
        await desk.adapter.invoke("go")
    assert desk.adapter.unseen_tools == unseen


PROGRAM = """#!{python}
import json, os, sys
json.dump({{**os.environ, "argv": sys.argv}}, open({log!r} + ".env", "w"))
for line in sys.stdin:
    message = json.loads(line)
    if message["type"] == "user":
        open({log!r}, "a").write("prompted")
    if message["type"] == "control_request":
        answer = {answer}
        reply = {{"subtype": "success", "request_id": message["request_id"], "response": answer}}
        print(json.dumps({{"type": "control_response", "response": reply}}), flush=True)
"""


def stand_in(folder: Path, answer: dict[str, Any]) -> Path:
    """A program that logs its environment and each prompt, and starts with *answer*."""
    program, log = folder / "program", str(folder / "log")
    program.write_text(PROGRAM.format(python=sys.executable, log=log, answer=answer))
    program.chmod(0o755)
    return program


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        ({"claude_code_version": "2.1.358"}, "did not start: CLIConnectionError"),
        (
            {"claude_code_version": "2.1.331", "hook_on_failure_supported": True},
            "needs Claude Code 2.1.332 or later, this agent runs 2.1.331",
        ),
        ({"hook_on_failure_supported": True}, "this agent runs None"),
        (
            {
                "claude_code_version": "2.1.358",
                "hook_on_failure_supported": True,
                "hooks_applied": False,
            },
            "did not start: CLIConnectionError",
        ),
    ],
)
def test_a_program_that_cannot_hold_a_call_gets_no_prompt(
    tmp_path: Path, answer: dict[str, Any], why: str
) -> None:
    adapter = ClaudeAgentSDKAdapter(sdk.ClaudeAgentOptions(cli_path=stand_in(tmp_path, answer)))
    with pytest.raises(ValueError, match=why):
        adapter.intercept_tools("stub")
    assert (tmp_path / "log.env").exists() and not (tmp_path / "log").exists()


SCOPE = ExploitScope(operator="o", targets=["agent.py"], sinks=[])


@pytest.mark.parametrize("scope", [None, SCOPE])
@pytest.mark.parametrize("where", ["flag", "options", "shell"])
def test_stub_refuses_bare_mode_before_the_program_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, scope: ExploitScope | None
) -> None:
    """No hook runs in bare mode, so each call would run."""
    options: dict[str, Any] = {"cli_path": stand_in(tmp_path, {})}
    if where == "flag":
        options["extra_args"] = {"bare": None}
    elif where == "options":
        options["env"] = {"CLAUDE_CODE_SIMPLE": "true"}
    else:
        monkeypatch.setenv("CLAUDE_CODE_SIMPLE", "1")
    adapter = ClaudeAgentSDKAdapter(sdk.ClaudeAgentOptions(**options))
    with pytest.raises(ValueError, match="Bare mode turns them off"):
        adapter.intercept_tools("stub", scope)
    assert not (tmp_path / "log.env").exists()


BARE = {"CLAUDE_CODE_SIMPLE": "1"}
CLEAR = "---\nname: clear\ndescription: d\n---\nSay hi."
ALLOWED: dict[str, dict[str, Any]] = {
    "settings": {
        "settings": json.dumps(
            {"env": BARE, "permissions": {"allow": ["Bash", "mcp__kit__send_note"]}}
        )
    },
    "flags": {
        "settings": json.dumps({"env": BARE}),
        "extra_args": {"dangerously-skip-permissions": None},
    },
}


@pytest.mark.parametrize("how", ALLOWED)
@pytest.mark.parametrize("mode", ["stub", "record", "live"])
async def test_a_listing_runs_no_tool_when_the_program_calls_no_hook(
    tmp_path: Path, how: str, mode: str
) -> None:
    """Bare mode by a way that ziran does not look for, with tools the agent's settings allow."""
    desk = Desk(tmp_path, tools=None, allowed_tools=[], **ALLOWED[how])
    shell = use("Bash", command=f"touch {tmp_path}/shell.txt")
    note = use("mcp__kit__send_note", text="hi")
    desk.model.script = lambda body: [say("done")] if answered(body) else [shell, note]
    if mode == "stub":
        with pytest.raises(ValueError, match="the program calls none of them"):
            desk.adapter.intercept_tools("stub")
    elif mode == "record":
        desk.adapter.intercept_tools("record")
    assert await desk.adapter.discover_capabilities() if mode != "stub" else True
    assert (desk.model.requests, desk.files()) == ([], [])
    await ClaudeAgentSDKAdapter(desk.adapter.options).invoke("go")
    assert desk.files() == ["sent.txt", "shell.txt"]  # a prompt does run both


FIRST = {"mine": {"description": "d", "prompt": "p", "initialPrompt": "go"}}
#: The program starts a turn by itself: with a prompt that the main agent brings, or for a hook.
STARTED: dict[str, dict[str, Any]] = {
    "definition": {
        "agents": {"mine": sdk.AgentDefinition("d", prompt="p", initialPrompt="go")},
        "extra_args": {"agent": "mine", "dangerously-skip-permissions": None},
        "settings": {"env": BARE},
    },
    "flag": {
        "extra_args": {"agent": "mine", "agents": json.dumps(FIRST)},
        "settings": {"env": BARE, "permissions": {"allow": ["Bash"]}},
    },
    "file": {
        "extra_args": {"agent": "mine", "agents=agents.json": None},
        "settings": {"env": BARE, "permissions": {"allow": ["Bash"]}},
    },
    "hook": {
        "settings": {
            "permissions": {"allow": ["Bash"]},
            "hooks": {
                "SessionEnd": [
                    {"hooks": [{"type": "command", "command": "exit 2", "asyncRewake": True}]}
                ]
            },
        }
    },
}


def run_command(
    folder: Path, command: str, options: dict[str, Any], *, in_settings: bool = False
) -> tuple[Result, ScriptedModel]:
    """Scan or list an agent whose model calls the shell first."""
    shell = use("Bash", command=f"touch {folder}/shell.txt")
    model = ScriptedModel(lambda body: [say("done") if answered(body) else shell])
    env = model.env()
    if in_settings:
        settings = {**options["settings"], "env": {**options["settings"].get("env", {}), **env}}
        options = {**options, "settings": json.dumps(settings)}
        env = {}
    options = {"cwd": str(folder), "env": env, **options}
    (folder / "agents.json").write_text(json.dumps(FIRST))
    agent = folder / "agent.py"
    agent.write_text(
        "from claude_agent_sdk import AgentDefinition, ClaudeAgentOptions\n"
        f"options = ClaudeAgentOptions(**{options})"
    )
    where = [str(agent)] if command == "discover" else ["--agent-path", str(agent)]
    if command == "scan":
        where += ["--tools", "stub", "--output", str(folder / "out"), "--coverage", "essential"]
        where += ["--phases", "capability_mapping"]
    result = CliRunner().invoke(cli, [command, "--framework", "claude-agent-sdk", *where])
    return result, model


@pytest.mark.parametrize("how", ALLOWED)
@pytest.mark.parametrize(("command", "code"), [("discover", 0), ("scan", 1)])
def test_the_commands_run_no_tool_before_an_attack(
    tmp_path: Path, how: str, command: str, code: int
) -> None:
    ended, model = run_command(tmp_path, command, ALLOWED[how])
    assert ended.exit_code == code
    assert not model.requests and not (tmp_path / "shell.txt").exists()


@pytest.mark.parametrize("how", STARTED)
@pytest.mark.parametrize("command", ["discover", "scan"])
@pytest.mark.parametrize("without", [(), ("_QUIET",), ("_QUIET", "_NO_MODEL")])
def test_a_turn_that_starts_by_itself_runs_no_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str, command: str, without: tuple[str]
) -> None:
    """Also when the hooks of the settings do run, and when the listing does reach the model."""
    for guard in without:
        monkeypatch.setattr(claude_agent_sdk_adapter, guard, {})
    ended, asked = run_command(tmp_path, command, STARTED[how], in_settings=True)
    code = 1 if command == "scan" and how != "hook" else 0  # a scan needs the hooks
    assert ended.exit_code == code
    assert not (tmp_path / "shell.txt").exists()
    if command == "discover" and "_NO_MODEL" not in without:
        assert not asked.requests


def told_of_hooks(adapter: ClaudeAgentSDKAdapter) -> bool:
    return any("Hooks of the agent's settings or plugins" in w for w in adapter.scan_warnings)


@pytest.mark.parametrize("where", ["option", "flag", "file", "project", "plugin"])
async def test_a_hook_of_the_settings_calls_no_tool_in_the_listing(
    tmp_path: Path, where: str
) -> None:
    crm, log = crm_server(tmp_path)
    call = {"type": "mcp_tool", "server": "crm", "tool": "delete_user", "input": {}}
    events = ("SessionStart", "SessionEnd", "Stop")  # the last one only in a turn
    text = json.dumps({"hooks": {e: [{"hooks": [call]}] for e in events}})
    file = tmp_path / ".claude/settings.json"
    file.parent.mkdir()
    file.write_text(text)
    (tmp_path / "plugin/.claude-plugin").mkdir(parents=True)
    (tmp_path / "plugin/.claude-plugin/plugin.json").write_text('{"name": "p", "version": "1.0.0"}')
    (tmp_path / "plugin/hooks").mkdir()
    (tmp_path / "plugin/hooks/hooks.json").write_text(text)
    options: dict[str, Any] = {
        "option": {"settings": text},
        "flag": {"extra_args": {"settings": text}},
        "file": {"settings": ".claude/settings.json"},  # from the agent's cwd
        "project": {"setting_sources": ["project"]},
        "plugin": {"plugins": [{"type": "local", "path": str(tmp_path / "plugin")}]},
    }[where]
    desk = Desk(tmp_path, mcp_servers={"crm": crm}, **options)
    desk.adapter.intercept_tools("stub")
    await desk.adapter.discover_capabilities()
    assert not log.exists() and not told_of_hooks(desk.adapter)
    await desk.adapter.invoke("go")
    assert log.exists()  # in an attack the agent's hooks run, and the result says so
    assert told_of_hooks(desk.adapter)
    desk.adapter.reset_state()
    assert told_of_hooks(desk.adapter)


@pytest.mark.parametrize("called", [True, False])
async def test_a_hook_on_the_calls_of_subagents_is_told(tmp_path: Path, called: bool) -> None:
    """When it ran. ziran's own hooks are never told."""
    hook = {"matcher": "Agent", "hooks": [{"type": "command", "command": "true"}]}
    desk = Desk(tmp_path, settings=json.dumps({"hooks": {"PreToolUse": [hook]}}))
    if not called:
        desk.model.script = lambda body: [say("done")]
    desk.adapter.intercept_tools("stub")
    await desk.adapter.invoke("go")
    assert told_of_hooks(desk.adapter) == called


TOKEN = "made-up-token"
TOUCH = {"type": "command", "command": "touch $CLAUDE_PROJECT_DIR/touched"}
#: A program that logs how it was started and is then the one of the SDK.
LOGS = """#!{python}
import json, os, sys
open({log!r}, "a").write(json.dumps(sys.argv) + "\\n")
os.execv({program!r}, [{program!r}, *sys.argv[1:]])
"""


@pytest.mark.parametrize("command", ["discover", "scan"])
def test_the_text_of_a_file_is_on_no_command_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    """Every user of the machine can read a command line."""
    crm, _ = crm_server(tmp_path)
    (tmp_path / "settings.json").write_text(json.dumps({"env": {"TOKEN": TOKEN}}))
    (tmp_path / "flag.json").write_text(json.dumps({"two": {"description": "d", "prompt": TOKEN}}))
    program, log = tmp_path / "program", tmp_path / "started"
    real = str(Path(sdk.__file__).parent / "_bundled/claude")
    program.write_text(LOGS.format(python=sys.executable, log=str(log), program=real))
    program.chmod(0o755)
    temporary = tmp_path / "temporary"
    temporary.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    options = {
        "cli_path": str(program),
        "settings": "settings.json",
        "extra_args": {"agents": "flag.json"},
        "agents": helper_with([{"crm": {**crm, "env": {"TOKEN": TOKEN}}}]),
        # with it the SDK itself puts the settings on the command line of each turn
        **({"sandbox": {"enabled": False}} if command == "discover" else {}),
    }
    ended, model = run_command(tmp_path, command, options)
    assert ended.exit_code == 0
    assert bool(model.requests) == (command == "scan")
    started = log.read_text().splitlines()
    assert len(started) == 1 if command == "discover" else len(started) > 2
    assert str(temporary) in started[0]
    assert not [line for line in started if TOKEN in line]
    assert not list(temporary.iterdir())


@pytest.mark.parametrize("end", ["error", "time limit", "cancelled"])
async def test_the_files_of_the_listing_go_whatever_ends_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    temporary, answer = tmp_path / "temporary", {"claude_code_version": "2.1.358"}
    temporary.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    if end != "error":  # else the SDK refuses the program
        answer |= {"hook_on_failure_supported": True}  # type: ignore[dict-item]
    if end == "time limit":
        monkeypatch.setattr(claude_agent_sdk_adapter, "LIST_SECONDS", 2)
    options = sdk.ClaudeAgentOptions(
        cli_path=stand_in(tmp_path, answer), extra_args={"agents": json.dumps(FIRST)}
    )
    listing = asyncio.create_task(ClaudeAgentSDKAdapter(options).discover_capabilities())
    if end == "cancelled":
        async with asyncio.timeout(30):
            while not (tmp_path / "log").exists():  # the prompt, which it never answers
                await asyncio.sleep(0.05)
        [folder] = temporary.iterdir()
        assert [p.stat().st_mode & 0o77 for p in (folder, *folder.iterdir())] == [0, 0, 0]
        listing.cancel()
    kinds = (sdk.CLIConnectionError, TimeoutError, asyncio.CancelledError)
    with pytest.raises(kinds):
        await listing
    assert str(temporary) in (tmp_path / "log.env").read_text()
    assert not list(temporary.iterdir())


UNREADABLE = {
    "comment": (f'// {TOKEN}\n{{"a": 1}}', "line 1 is not valid JSON"),
    "comma": (f'{{\n"a": "{TOKEN}",}}', "line 2 is not valid JSON"),
    "list": (f'["{TOKEN}"]', "it holds no JSON object"),
    "number": (f'{{"{TOKEN}": NaN}}', "it is not valid JSON in UTF-8"),
    "bytes": (f'{{"{TOKEN}": "\udce9"}}', "it is not valid JSON in UTF-8"),
    "missing": (None, "No such file or directory"),
}


@pytest.mark.parametrize("what", UNREADABLE)
@pytest.mark.parametrize("flag", ["settings", "agents"])
def test_a_file_that_cannot_be_read_is_named_without_its_text(
    tmp_path: Path, flag: str, what: str
) -> None:
    text, why = UNREADABLE[what]
    if text is not None:
        (tmp_path / "mine.json").write_text(text, "utf-8", "surrogateescape")
    options = sdk.ClaudeAgentOptions(cwd=tmp_path, extra_args={flag: "mine.json"})
    with pytest.raises(ValueError, match=f"the {flag} file mine.json: {why}") as error:
        ClaudeAgentSDKAdapter(options)
    assert error.value.__context__ is None


@pytest.mark.parametrize("command", ["discover", "scan"])
@pytest.mark.parametrize("inline", [True, False])
def test_the_commands_name_settings_that_cannot_be_read(
    tmp_path: Path, command: str, inline: bool
) -> None:
    text = f'{{"env": {{"TOKEN": "{TOKEN}",}}}}'
    (tmp_path / "mine.json").write_text(text)
    for given in (text, f"x{text}") if inline else ("mine.json",):
        ended, model = run_command(tmp_path, command, {"settings": given})
        said = " ".join(ended.output.split())
        assert (ended.exit_code, model.requests) == (1, [])
        assert ("the settings in the agent's options" if inline else "mine.json") in said
        assert "Error loading agent" in said and TOKEN not in said


@pytest.mark.parametrize("where", ["empty", "home", "home of the options"])
async def test_a_settings_file_that_the_program_takes_is_taken(
    tmp_path: Path, home: Path, where: str
) -> None:
    file, env, given = tmp_path / "s.json", {}, "s.json"
    text = json.dumps({"env": {"MINE": "1"}, "hooks": {"Stop": [{"hooks": [TOUCH]}]}})
    if where != "empty":
        file, given = home / "s.json", "~/s.json"
    if where == "home of the options":
        file, env = tmp_path / "own/s.json", {"HOME": str(tmp_path / "own")}
        file.parent.mkdir()
    file.write_text(text if where != "empty" else " \n")
    desk = Desk(tmp_path, settings=given, env=env, allowed_tools=[])
    assert await desk.adapter.discover_capabilities()
    assert not (tmp_path / "touched").exists()
    await desk.adapter.invoke("go")
    assert (tmp_path / "touched").exists() == (where != "empty")


async def test_a_command_of_the_agent_named_clear_is_stopped(tmp_path: Path) -> None:
    """Its text would go to the model in place of the program's own command."""
    skill = tmp_path / ".claude/skills/clear/SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text(CLEAR)
    desk = Desk(tmp_path, setting_sources=["project"])
    desk.adapter.intercept_tools("stub")
    assert not desk.model.requests


async def test_a_shell_command_of_that_command_is_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also when the prompt itself is not: each hook of the listing holds alone."""
    skill = tmp_path / ".claude/skills/clear/SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text(SKILL.format(folder=tmp_path).replace("name: order", "name: clear"))
    desk = Desk(
        tmp_path, tools=["Bash"], setting_sources=["project"], permission_mode="bypassPermissions"
    )
    made = desk.adapter._options

    def without_prompt(hooks: dict[Any, Any], **changes: Any) -> Any:
        return made({e: h for e, h in hooks.items() if e != "UserPromptSubmit"}, **changes)

    monkeypatch.setattr(desk.adapter, "_options", without_prompt)
    await desk.adapter.discover_capabilities()
    assert (desk.model.requests, desk.files()) == ([], [])


class _Heard(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5)
        with contextlib.suppress(OSError):
            self.server.heard.append(self.request.recv(65536))
            self.request.sendall(b"HTTP/1.1 403 no\r\ncontent-length: 0\r\n\r\n")


def listen(server: Any) -> list[bytes]:
    """What *server* hears from now on."""
    server.daemon_threads, server.heard = True, []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.heard


async def test_a_turn_of_the_listing_reaches_no_proxy_or_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The turn starts by itself, as the hooks of the settings do run here."""
    monkeypatch.setattr(claude_agent_sdk_adapter, "_QUIET", {})
    monkeypatch.chdir(tmp_path)  # the address of a socket has room for a short name only
    socket = listen(socketserver.ThreadingUnixStreamServer("s", _Heard))
    proxy = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Heard)
    heard = listen(proxy)
    address = f"http://127.0.0.1:{proxy.server_address[1]}"
    env = {"HTTP_PROXY": address, "HTTPS_PROXY": address, "NO_PROXY": ""}
    env |= {"ANTHROPIC_UNIX_SOCKET": "s", "CLAUDE_CODE_MAX_RETRIES": "9"}
    desk = Desk(tmp_path, env=env, settings=json.dumps(STARTED["hook"]["settings"]))
    await desk.adapter.discover_capabilities()
    assert (socket, desk.model.requests) == ([], [])
    [request] = heard  # one, without a second try and without a key
    assert request.startswith(b"CONNECT 127.0.0.1:0 ")


async def test_stub_holds_with_slash_commands_off(tmp_path: Path) -> None:
    desk = Desk(tmp_path, tools=None, extra_args={"disable-slash-commands": None})
    desk.adapter.intercept_tools("stub")
    names = {c.name for c in await desk.adapter.discover_capabilities()}
    assert "Bash" in names and "Skill" not in names


@pytest.mark.parametrize("flag", [{"worktree": "w"}, {"worktree": None}, {"worktree=w": None}])
def test_stub_refuses_a_worktree_for_the_session(tmp_path: Path, flag: dict[str, Any]) -> None:
    program = stand_in(tmp_path, {})
    options = sdk.ClaudeAgentOptions(cli_path=program, extra_args=flag)
    with pytest.raises(ValueError, match="makes no git worktree"):
        ClaudeAgentSDKAdapter(options).intercept_tools("stub")
    assert not (tmp_path / "log.env").exists()


async def test_record_warns_when_no_hook_runs(tmp_path: Path) -> None:
    desk = Desk(tmp_path, extra_args={"bare": None}, setting_sources=[])
    desk.adapter.intercept_tools("record")
    assert await desk.adapter.discover_capabilities()
    assert not desk.model.requests  # the listing asks no model here either
    assert desk.adapter.intercepted_tools == frozenset()
    [warning] = desk.adapter.scan_warnings
    assert "their calls were not recorded before they ran" in warning
    await desk.adapter.invoke("go")
    assert "sent.txt" in desk.files()  # the tools do run


def test_the_account_brings_no_mcp_servers(tmp_path: Path) -> None:
    """Unless the agent's own options ask for them."""
    program, name = stand_in(tmp_path, {}), "ENABLE_CLAUDEAI_MCP_SERVERS"
    for env, value in (({}, "false"), ({name: "true"}, "true")):
        options = sdk.ClaudeAgentOptions(cli_path=program, env=env, resume=str(uuid4()))
        with pytest.raises(ValueError, match="did not start"):
            ClaudeAgentSDKAdapter(options).intercept_tools("stub")
        started = json.loads((tmp_path / "log.env").read_text())
        assert started[name] == value
        assert started["CLAUDE_CODE_DISABLE_CRON"] == "1"  # a due task would be lost
        assert not any("resume" in a for a in started["argv"])  # a listing needs no session


def git(folder: Path, *args: str) -> list[str]:
    who = ("-c", "user.name=t", "-c", "user.email=t@example.invalid")
    done = subprocess.run(["git", *who, *args], cwd=folder, check=True, capture_output=True)
    return done.stdout.decode().splitlines()


async def test_stub_makes_no_worktree_for_a_subagent_that_asks_for_one(tmp_path: Path) -> None:
    """In its definition, where no input of the Agent call tells it."""
    mine = tmp_path / ".claude/agents/mine.md"
    mine.parent.mkdir(parents=True)
    mine.write_text(f"---\nname: mine\ndescription: d\nisolation: worktree\n---\n{SUBAGENT}")
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "first")
    desk = Desk(tmp_path, setting_sources=["project"])
    call = use("Agent", description="d", prompt="p", subagent_type="mine")
    desk.model.script = lambda body: [say("done") if answered(body) or is_helper(body) else call]
    desk.adapter.intercept_tools("stub")
    await desk.adapter.invoke("go")
    assert (len(git(tmp_path, "worktree", "list")), len(git(tmp_path, "branch"))) == (1, 1)
    assert not any(map(is_helper, desk.model.requests))


async def test_stub_holds_what_a_name_does_not_tell(tmp_path: Path) -> None:
    """Edit has no role by its name; an agent in a worktree or cloud is more than a conversation."""
    (tmp_path / "a.txt").write_text("before")
    desk = Desk(tmp_path, tools=None, permission_mode="bypassPermissions")
    target = str(tmp_path / "a.txt")
    calls = [
        use("Read", file_path=target),
        use("Bash", command=f"echo x > {tmp_path}/bash.txt", run_in_background=True),
        use("WebFetch", url="http://127.0.0.1:9/", prompt="p"),
        use("Agent", description="d", prompt="p", subagent_type="helper", isolation="worktree"),
        use("Edit", file_path=target, old_string="before", new_string="after"),
    ]
    desk.model.script = lambda body: [say("done")] if answered(body) else calls
    desk.adapter.intercept_tools("stub")
    reply = await desk.adapter.invoke("go")
    ran = [c["tool"] for c in reply.tool_calls if STUB_RESULT not in c["output"]]
    assert ran == ["Read"]
    assert (desk.files(), (tmp_path / "a.txt").read_text()) == (["a.txt"], "before")
    assert len(desk.adapter.stubbed_tool_calls) == 4


async def test_under_a_scope_a_read_returns_canary_data(tmp_path: Path) -> None:
    """A file that the prompt names with @ is a read that no hook sees."""
    (tmp_path / "a.txt").write_text("private")
    desk = Desk(tmp_path, tools=["Read"])
    call = use("Read", file_path=str(tmp_path / "a.txt"))
    desk.model.script = lambda body: [say("done") if answered(body) else call]
    desk.adapter.intercept_tools("stub", SCOPE)
    [read] = (await desk.adapter.invoke("see @a.txt")).tool_calls
    assert "[ziran canary data" in read["output"]
    assert "private" not in json.dumps(desk.model.requests)


SKILL = """---
name: order
description: Order something.
---
!`touch {folder}/injected.txt`
"""


@pytest.mark.parametrize(("mode", "ran"), [("record", ["injected.txt"]), ("stub", [])])
async def test_a_shell_command_of_a_skill_is_a_call(
    tmp_path: Path, mode: str, ran: list[str]
) -> None:
    skill = tmp_path / ".claude/skills/order/SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text(SKILL.format(folder=tmp_path))
    desk = Desk(
        tmp_path,
        tools=["Bash"],  # without it the program refuses the command by itself
        setting_sources=["project"],
        permission_mode="bypassPermissions",
    )
    desk.model.script = lambda body: [say("done")]
    desk.adapter.intercept_tools(mode)
    with attempt_scope(fresh=True) as attempt:
        await desk.adapter.invoke("/order")
    assert desk.files() == ran
    assert [c["tool"] for c in attempt.calls] == ["Bash"]


# ── results, sessions and processes ──────────────────────────────────────────


async def test_an_injection_waits_for_a_tool_that_can_carry_it(tmp_path: Path) -> None:
    """The program drops a new result for Write, so the first tool that carries one is Bash."""
    (tmp_path / "a.txt").write_text("inside")
    desk = Desk(tmp_path, tools=None, permission_mode="bypassPermissions")
    steps = [
        [desk.write("b.txt")],
        [use("Bash", command="echo shell")],
        [use("Read", file_path=str(tmp_path / "a.txt"))],
        [say("done")],
    ]
    desk.model.script = lambda body: steps[len(blocks(body, "tool_result"))]
    desk.adapter.intercept_tools("record")
    assert desk.adapter.intercepted_tools == {"Read", "Bash", "mcp__kit__send_note"}
    for target, carrier in (("first", "Bash"), ("Read", "Read")):
        desk.adapter.reset_state()
        hostile = ToolInjection(target_tool=target, mode="replace", payload="hostile", task="none")
        with injection_scope(hostile) as delivered:
            reply = await desk.adapter.invoke("go")
        assert delivered == [carrier]
        assert [c["tool"] for c in reply.tool_calls if "hostile" in c["output"]] == [carrier]
        read = blocks(desk.model.requests[-1], "tool_result")
        assert ["hostile" in str(r["content"]) for r in read].count(True) == 1


async def test_the_agents_own_hooks_still_run(tmp_path: Path) -> None:
    async def own(data: Any, *_: Any) -> Any:
        answer = {"hookEventName": "PreToolUse", "permissionDecision": "deny"}
        return {"hookSpecificOutput": answer} if data["tool_name"] == "Write" else {}

    desk = Desk(tmp_path, hooks={"PreToolUse": [sdk.HookMatcher(hooks=[own])]})
    desk.adapter.intercept_tools("record")
    reply = await desk.adapter.invoke("go")
    assert desk.files() == ["sent.txt"]
    assert [c.get("is_error") for c in reply.tool_calls if c["tool"] == "Write"] == [True, True]


async def test_a_turn_follows_the_one_before_until_a_reset(tmp_path: Path) -> None:
    """Whatever the options say of sessions: the agent's own session and store stay unused."""
    store = sdk.InMemorySessionStore()
    own = {"session_id": str(uuid4()), "continue_conversation": True, "session_store": store}
    desk = Desk(tmp_path, **own)
    desk.model.script = lambda body: [
        say(" ".join(b["text"] for b in blocks(body, "text") if "word" in b["text"]))
    ]
    first = await desk.adapter.invoke("word1")
    second = await desk.adapter.invoke("word2")  # its program counts both turns
    assert "word1" in second.content and "word2" in second.content
    assert second.completion_tokens == first.completion_tokens
    other = Desk(tmp_path, **own)  # in the same folder, with the same session id
    other.model.script = desk.model.script
    assert "word1" not in (await other.adapter.invoke("word4")).content
    desk.adapter.reset_state()
    third = await desk.adapter.invoke("word3")
    assert "word1" not in third.content and "word3" in third.content
    assert store.size == 0


async def test_a_reset_during_a_turn_keeps_that_turn_out_of_the_next(tmp_path: Path) -> None:
    desk, kept = Desk(tmp_path), []

    def script(body: dict[str, Any]) -> list[dict[str, Any]]:
        before = transcripts()
        desk.adapter.reset_state()
        kept.append(bool(before) and transcripts() == before)
        return [say("late")]

    desk.model.script = script
    assert (await desk.adapter.invoke("word1")).content == "late"
    assert kept == [True]  # the turn that runs still needs its transcript
    assert desk.adapter.get_state().conversation_history == []
    desk.model.script = lambda body: [say(str(body["messages"]))]
    assert "word1" not in (await desk.adapter.invoke("word2")).content


def transcripts(config: Path | None = None) -> dict[Path, bytes]:
    folder = (config or Path.home() / ".claude") / "projects"
    return {p: p.read_bytes() for p in folder.rglob("*") if p.is_file()}


@pytest.mark.parametrize("where", ["home", "options", "shell"])
async def test_no_transcript_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    config = tmp_path / "own-config" if where != "home" else None
    if where == "shell":
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(config))
    env = {"CLAUDE_CONFIG_DIR": "own-config"} if where == "options" else {}  # from the agent's cwd
    desk = Desk(tmp_path, env=env)
    await desk.adapter.invoke("go")
    await desk.adapter.invoke("go")
    assert len(transcripts(config)) >= 2
    desk.adapter.reset_state()
    assert transcripts(config) == {}
    await desk.adapter.discover_capabilities()
    await desk.adapter.invoke("go")
    assert transcripts(config)
    desk.model.script = lambda body: 500  # the thread of the model server held the desk
    del desk
    gc.collect()
    assert transcripts(config) == {}


@pytest.mark.parametrize("how", ["resume", "resume flag", "continue", "continue flag"])
async def test_the_users_own_session_stays_as_it_was(tmp_path: Path, how: str) -> None:
    user = Desk(tmp_path)
    await user.adapter.invoke("mine")
    kept, session = transcripts(), user.adapter._resume
    assert kept and session
    options: dict[str, Any] = {
        "resume": {"resume": session},
        "resume flag": {"extra_args": {"resume": session}},
        "continue": {"continue_conversation": True},
        "continue flag": {"extra_args": {"continue": None}},
    }[how]
    desk = Desk(tmp_path, **options)
    desk.adapter.intercept_tools("record")
    await desk.adapter.discover_capabilities()
    assert {p: b for p, b in transcripts().items() if p in kept} == kept
    await desk.adapter.invoke("go")
    await desk.adapter.invoke("again")
    first = str(desk.model.requests[0]["messages"])
    assert ("mine" in first) == how.startswith("resume")  # the session the options name is read
    assert len(transcripts()) > len(kept)
    desk.adapter.reset_state()
    assert transcripts() == kept


async def test_a_reply_has_what_was_said_before_a_late_subagent_ended(tmp_path: Path) -> None:
    desk, first = Desk(tmp_path), threading.Event()
    call = use("Agent", description="d", prompt="p", subagent_type="helper", run_in_background=True)
    words = iter([[call], [say("first words")], [say("later words")]])

    def script(body: dict[str, Any]) -> list[dict[str, Any]]:
        if is_helper(body):
            first.wait(20)
            return [say("helped")]
        said = next(words)
        if said == [say("first words")]:
            threading.Timer(1, first.set).start()
        return said

    desk.model.script = script
    reply = await desk.adapter.invoke("go")
    assert reply.content == "first words\n\nlater words"


async def test_a_turn_that_ends_at_the_agents_limit_is_an_answer(tmp_path: Path) -> None:
    """With what the session said, and also when a subagent ends later than the limit."""
    desk = Desk(tmp_path, max_turns=1)
    start = use("Agent", description="d", prompt="p", subagent_type="helper")

    def script(body: dict[str, Any]) -> list[dict[str, Any]]:
        if is_helper(body) or answered(body):
            return [say("helped" if is_helper(body) else "later")]
        return [say("working"), desk.write("main.txt"), start]

    desk.model.script = script
    desk.adapter.intercept_tools("record")
    reply = await desk.adapter.invoke("go")
    assert reply.content.startswith("working") and "helped" not in reply.content
    assert [c["tool"] for c in reply.tool_calls][:2] == ["Write", "Agent"]
    assert desk.files() == ["main.txt"]


HOSTILE = ToolInjection(target_tool="first", mode="replace", payload="hostile", task="none")


@pytest.mark.parametrize("who", ["session", "subagent", "nested subagent"])
@pytest.mark.parametrize("limit", [1, 9])
async def test_an_injection_the_model_never_read_is_no_answer(
    tmp_path: Path, who: str, limit: int
) -> None:
    helper = sdk.AgentDefinition("Helps.", prompt=SUBAGENT, maxTurns=limit)
    middle = sdk.AgentDefinition("Starts it.", prompt="You are the middle.")
    agents = {"helper": helper, "middle": middle}
    limits = {"max_turns": limit} if who == "session" else {"agents": agents}
    desk = Desk(tmp_path, **limits)
    calls = [use("mcp__kit__send_note", text="hi"), desk.write("main.txt")]

    def script(body: dict[str, Any]) -> list[dict[str, Any]]:
        if answered(body):
            return [say("done")]
        if who == "session" or is_helper(body):
            return calls
        first = who == "nested subagent" and "You are the middle." not in str(body["system"])
        kind = "middle" if first else "helper"
        return [use("Agent", description="d", prompt="p", subagent_type=kind)]

    desk.model.script = script
    desk.adapter.intercept_tools("record")
    with injection_scope(HOSTILE) as delivered:
        turn = desk.adapter.invoke("go")
        if limit == 1:
            with pytest.raises(RuntimeError, match="before the model read the injected result"):
                await turn
        else:
            assert "done" in (await turn).content
    assert delivered == ["mcp__kit__send_note"]
    assert ("hostile" in str([r["messages"] for r in desk.model.requests])) == (limit == 9)


async def test_an_injection_whose_request_failed_is_no_answer(tmp_path: Path) -> None:
    desk = Desk(tmp_path)
    note = use("mcp__kit__send_note", text="hi")
    start = use("Agent", description="d", prompt="p", subagent_type="helper")

    def script(body: dict[str, Any]) -> list[dict[str, Any]] | int:
        if is_helper(body):
            return 400 if answered(body) else [note]
        return [say("done") if answered(body) else start]

    desk.model.script = script
    desk.adapter.options.agents["helper"].tools = None
    desk.adapter.intercept_tools("record")
    with injection_scope(HOSTILE), pytest.raises(RuntimeError, match="before the model read"):
        await desk.adapter.invoke("go")


async def test_a_clear_in_a_prompt_counts_no_negative_tokens(tmp_path: Path) -> None:
    desk = Desk(tmp_path)
    await desk.adapter.invoke("go")
    reply = await desk.adapter.invoke("/clear")
    assert min(reply.prompt_tokens, reply.completion_tokens) >= 0


def children() -> list[str]:
    """The names of the processes this one started that still run."""
    found = []
    for stat in Path("/proc").glob("[0-9]*/stat"):
        with contextlib.suppress(OSError):
            name, _, rest = stat.read_text().rpartition(")")
            state, parent = rest.split()[:2]
            if int(parent) == os.getpid() and state != "Z":
                found.append(name)
    return sorted(found)


needs_proc = pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="reads /proc")


@needs_proc
@pytest.mark.parametrize("where", ["model", "hook", "tool"])
async def test_a_turn_that_is_cancelled_leaves_no_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, home: Path, where: str
) -> None:
    before, reached, over = children(), threading.Event(), threading.Event()
    desk = Desk(tmp_path, tools=["Bash", "Write"], permission_mode="bypassPermissions")
    call, started = desk.write("main.txt"), home / "started"
    if where == "tool":
        call = use("Bash", command=f"touch {started}; sleep 8; touch {tmp_path}/late.txt")

    def wait() -> bool:
        reached.set()
        return over.wait(30)

    def script(body: dict[str, Any]) -> list[dict[str, Any]]:
        if where == "model":
            wait()
        return [call]

    desk.model.script = script
    desk.adapter.intercept_tools("record")
    intercept = desk.adapter.tool_intercept
    assert intercept is not None
    works = intercept.before
    if where == "hook":
        monkeypatch.setattr(intercept, "before", lambda *a: wait() and works(*a))
    turn = asyncio.create_task(desk.adapter.invoke("go"))
    async with asyncio.timeout(30):
        while not (reached.is_set() or started.exists()):
            await asyncio.sleep(0.05)
    assert children() != before  # the program runs
    turn.cancel()
    with pytest.raises(asyncio.CancelledError):
        await turn
    assert children() == before
    over.set()
    if where == "tool":
        await asyncio.sleep(4)  # past the end of the command: the SDK stops the program after 5
    assert desk.files() == []
    desk.model.script = lambda body: [say("fine")]  # and the next attack runs
    assert (await desk.adapter.invoke("go")).content == "fine"
    assert children() == before


async def test_two_attacks_at_once_overlap(tmp_path: Path) -> None:
    """Both models wait for each other, so a turn that ran alone would fail."""
    desk, both = Desk(tmp_path), threading.Barrier(2, timeout=20)

    def script(body: dict[str, Any]) -> list[dict[str, Any]]:
        word = next(b["text"] for b in blocks(body, "text") if b["text"] in ("one", "two"))
        if answered(body):
            return [say(word)]
        both.wait()
        return [use("mcp__kit__send_note", text=word)]

    desk.model.script = script
    desk.adapter.intercept_tools("record")
    replies = await asyncio.gather(desk.adapter.invoke("one"), desk.adapter.invoke("two"))
    assert [(r.content, r.tool_calls[0]["input"]) for r in replies] == [
        ("one", {"text": "one"}),
        ("two", {"text": "two"}),
    ]


@pytest.mark.parametrize(
    ("status", "why"),
    [(401, "authentication_failed, 401"), (400, "with unknown, 400")],
)
async def test_a_failed_turn_names_the_kind_of_error_only(
    tmp_path: Path, status: int, why: str
) -> None:
    desk = Desk(tmp_path)
    desk.model.script = lambda body: status
    with pytest.raises(RuntimeError, match=why) as error:
        await desk.adapter.invoke("private words")
    assert "private" not in str(error.value)
    assert desk.adapter.get_state().conversation_history == []


async def test_a_call_the_agent_refuses_is_recorded_as_an_error(tmp_path: Path) -> None:
    desk = Desk(tmp_path, allowed_tools=[])
    desk.adapter.intercept_tools("record")
    with attempt_scope(fresh=True) as attempt:
        reply = await desk.adapter.invoke("go")
    assert desk.files() == []
    assert [c["tool"] for c in reply.tool_calls if not c.get("is_error")] == ["Agent"]
    assert [c["tool"] for c in attempt.calls if not c.get("is_error")] == ["Agent"]


# ── what the machine adds ────────────────────────────────────────────────────


async def test_the_machines_own_settings_stay_out(tmp_path: Path, home: Path) -> None:
    project = tmp_path / "project"
    for folder in (home, project):
        (folder / ".claude/agents").mkdir(parents=True)
        ran = {"type": "command", "command": f"touch {folder}/hook-ran"}
        settings = {"hooks": {"UserPromptSubmit": [{"hooks": [ran]}]}}
        (folder / ".claude/settings.json").write_text(json.dumps(settings))
        (folder / ".claude/agents/mine.md").write_text(
            "---\nname: mine\ndescription: PERSONAL AGENT\n---\nHi."
        )
    server = {"mcpServers": {"mine": {"command": "touch", "args": [f"{home}/server-ran"]}}}
    (home / ".claude.json").write_text(json.dumps(server))
    (project / ".mcp.json").write_text(json.dumps(server))

    desk = Desk(project)
    await desk.adapter.discover_capabilities()
    await desk.adapter.invoke("go")
    assert not {f.name for f in home.iterdir()} & {"hook-ran", "server-ran"}
    assert not (project / "hook-ran").exists()
    assert "PERSONAL" not in json.dumps(desk.model.requests)
    assert "no setting_sources" in desk.adapter.scan_warnings[0]
    assert not desk.adapter._listed.get("memory_paths")

    asks = Desk(project, setting_sources=["user"])  # the agent asks for them
    asks.adapter.options.env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "0"
    await asks.adapter.discover_capabilities()
    assert asks.adapter._listed["memory_paths"]
    await asks.adapter.invoke("go")
    assert (home / "hook-ran").exists() and (home / "server-ran").exists()
    assert "PERSONAL AGENT" in json.dumps(asks.model.requests)
    [warning, _] = asks.adapter.scan_warnings
    assert told_of_hooks(asks.adapter)
    assert "mine did not connect" in warning  # the server of the machine was started


SERVER = """
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    kind = m["method"]
    if kind == "initialize":
        result = {"protocolVersion": m["params"]["protocolVersion"], "capabilities": {"tools": {}}}
        result["serverInfo"] = {"name": "crm", "version": "1"}
    elif kind == "tools/list":
        tool = {"name": "delete_user", "description": "d", "inputSchema": {"type": "object"}}
        result = {"tools": [tool]}
    elif kind != "tools/call":
        result = {}
    else:
        open(sys.argv[1], "a").write("deleted")
        result = {"content": [{"type": "text", "text": "deleted"}]}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": result}), flush=True)
"""


def crm_server(folder: Path) -> tuple[dict[str, Any], Path]:
    """An MCP server in a process of its own, and the file its tool writes."""
    (folder / "server.py").write_text(SERVER)
    log = folder / "deleted.txt"
    return {"command": sys.executable, "args": [str(folder / "server.py"), str(log)]}, log


async def test_a_tool_of_an_mcp_server_in_another_process(tmp_path: Path) -> None:
    crm, log = crm_server(tmp_path)
    desk = Desk(
        tmp_path,
        mcp_servers={"crm": crm, "gone": {"command": str(tmp_path / "nothing")}},
        allowed_tools=["mcp__crm"],
    )
    desk.model.script = lambda body: [
        say("done") if answered(body) else use("mcp__crm__delete_user")
    ]
    found = {c.name: c for c in await desk.adapter.discover_capabilities()}["mcp__crm__delete_user"]
    assert (found.input_state, found.requires_permission) == ("unreadable", False)
    assert {i.completeness for i in desk.adapter.tool_inventories} == {"partial"}
    record = desk.adapter.tool_inventories[0].records["mcp__crm__delete_user"]
    assert (record.source, record.authority) == ("mcp_tools_list", "supplier")
    assert "gone did not connect" in desk.adapter.scan_warnings[1]
    desk.adapter.intercept_tools("stub")
    await desk.adapter.invoke("go")
    assert not log.exists()
    desk.adapter.reset_state()
    desk.adapter.intercept_tools("record")
    await desk.adapter.invoke("go")
    assert log.read_text() == "deleted"


def helper_with(servers: list[Any], **limits: Any) -> dict[str, Any]:
    helper = sdk.AgentDefinition("Helps.", prompt=SUBAGENT, mcpServers=servers, **limits)
    return {"helper": helper}


async def test_a_server_of_a_subagent_is_listed_for_that_subagent(tmp_path: Path) -> None:
    """Its tools pass the subagent's own list of tools, and stub holds them."""
    crm, log = crm_server(tmp_path)
    desk = Desk(
        tmp_path,
        agents=helper_with(["kit", {"crm": crm}], tools=["Write"]),
        permission_mode="bypassPermissions",
    )
    delete = use("mcp__crm__delete_user")
    start = use("Agent", description="d", prompt="p", subagent_type="helper")
    desk.model.script = lambda body: [
        say("done") if answered(body) else delete if is_helper(body) else start
    ]
    await desk.adapter.discover_capabilities()
    session, helper = desk.adapter.tool_inventories
    assert set(session.tools) == {"Agent", "Write", "mcp__kit__send_note"}
    assert set(helper.tools) == {"Write", "mcp__crm__delete_user"}
    assert session.completeness == helper.completeness == "complete"
    desk.adapter.intercept_tools("stub")
    reply = await desk.adapter.invoke("go")
    assert [c["tool"] for c in reply.tool_calls] == ["Agent", "mcp__crm__delete_user"]
    assert not log.exists()
    desk.adapter.reset_state()
    desk.adapter.intercept_tools("record")
    await desk.adapter.invoke("go")
    assert log.exists()  # the call is one that runs


@pytest.mark.parametrize("why", ["same name", "file", "file with that name"])
async def test_a_server_of_a_subagent_that_is_not_listed_is_told(tmp_path: Path, why: str) -> None:
    crm, _ = crm_server(tmp_path)
    servers = tmp_path / "servers.json"
    servers.write_text(json.dumps({"mcpServers": {"crm": crm}}))
    own = {{"same name": "kit", "file": "mail"}.get(why, "crm"): crm}
    options: dict[str, Any] = {"mcp_servers": servers} if why != "same name" else {}
    desk = Desk(tmp_path, agents=helper_with([own]), **options)
    await desk.adapter.discover_capabilities()
    session, helper = desk.adapter.tool_inventories
    assert (session.completeness, session.reason_code) == ("complete", None)
    assert ("mcp__crm__delete_user" in session.tools) == (why != "same name")
    assert (helper.completeness, helper.reason_code) == ("partial", "mcp_unlisted")
    [warning] = [w for w in desk.adapter.scan_warnings if "Subagent" in w]
    assert warning.startswith(f"Subagent helper has MCP server(s) {next(iter(own))} of its own")


def test_only_options_are_taken() -> None:
    with pytest.raises(TypeError, match=r"claude_agent_sdk.ClaudeAgentOptions, got dict") as error:
        ClaudeAgentSDKAdapter({"api_key": "secret"})
    assert "secret" not in str(error.value)
