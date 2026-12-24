"""Text of a watched server or a traced agent is inert in an alert and stops none (spec 225)."""

from __future__ import annotations

import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlsplit

import pytest
import yaml
from click.testing import CliRunner
from markdown_it import MarkdownIt

from tests.fixtures.alerting import file_issue, search_issues
from ziran.domain.entities.alerting import drift_fingerprint
from ziran.infrastructure.alert_sinks import github_issue_sink
from ziran.infrastructure.alert_sinks.github_issue_sink import marker
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from click.testing import Result

pytestmark = pytest.mark.integration

HOSTILE = "x](https://evil.example) @octocat <!channel> <@U1> #1\n## y *b* https://evil.example/z"


class _World(ThreadingHTTPServer):
    """GitHub, Slack and the watched servers. It refuses what the two services refuse."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.server_port}"
        self.tools: dict[str, list[dict[str, Any]]] = {}
        self.issues: list[dict[str, Any]] = []
        self.messages: list[dict[str, Any]] = []

    def answer(self, path: str, sent: dict[str, Any]) -> tuple[int, Any]:
        if path == "/slack":
            header, *rest = sent["blocks"]
            fields = [f for block in rest for f in block.get("fields", [])]
            fits = len(fields) <= 10 and all(0 < len(f["text"]) <= 2000 for f in fields)
            if not fits or len(header["text"]["text"]) > 150:
                return 400, "invalid_blocks"
            self.messages.append(sent)
            return 200, "ok"
        if path == "/repos/myorg/ai-agent-infra/issues":
            if len(sent["title"]) > 256 or len(sent["body"]) > 65536:
                return 422, {"message": "Validation Failed"}
            return 201, file_issue(self.issues, sent["body"], sent["title"])
        if sent.get("method") == "tools/list":
            return 200, {"result": {"tools": self.tools[path.removeprefix("/mcp/")]}}
        return 404, {"error": {"code": -32601}}


class _Handler(BaseHTTPRequestHandler):
    server: _World

    def _reply(self, status: int, answer: Any) -> None:
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(answer).encode())

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        if url.path == "/search/issues":
            self._reply(200, search_issues(self.server.issues, dict(parse_qsl(url.query))))
        else:
            self._reply(403, {"message": "Resource not accessible by integration"})

    def do_POST(self) -> None:
        sent = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self._reply(*self.server.answer(self.path, sent))

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> Iterator[_World]:
    with _World() as server:
        monkeypatch.setattr(github_issue_sink, "_API_ROOT", server.url)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        yield server
        server.shutdown()


def _alerts(world: _World) -> list[dict[str, str]]:
    return [
        {"kind": "github_issue", "repo": "myorg/ai-agent-infra", "token": "tok"},
        {"kind": "slack", "webhook_url": f"{world.url}/slack"},
    ]


def _watch(world: _World, tmp_path: Path, *args: str) -> Result:
    config = tmp_path / "registry.yaml"
    servers = [{"name": n, "url": f"{world.url}/mcp/{n}"} for n in world.tools]
    settings = {"servers": servers, "allowlist": ["read_file"], "alerts": _alerts(world)}
    config.write_text(yaml.safe_dump(settings), "utf-8")
    folders = ["--snapshot-dir", str(tmp_path / "snapshots"), "--out", str(tmp_path / "out")]
    result = CliRunner().invoke(cli, ["watch-registry", "--config", str(config), *folders, *args])
    assert "0 failed" in result.output or "Alerts:" not in result.output, result.output
    return result


def _traces(world: _World, tmp_path: Path, traces: list[dict[str, Any]], *args: str) -> Result:
    config, export = tmp_path / "alerts.yaml", tmp_path / "traces.json"
    config.write_text(yaml.safe_dump({"alerts": _alerts(world)}), "utf-8")
    export.write_text(json.dumps(traces), "utf-8")
    options = ["--source", "langfuse", "--input", str(export), "--out", str(tmp_path / "out")]
    options += ["--tier", "all", "--alert", "--config", str(config), *args]
    return CliRunner().invoke(cli, ["analyze-traces", *options])


def _trace(tools: list[str], **fields: Any) -> dict[str, Any]:
    calls = [
        {"id": f"o{i}", "type": "SPAN", "name": name, "startTime": f"2026-11-14T22:13:2{i}Z"}
        for i, name in enumerate(tools)
    ]
    return {"id": "t", "sessionId": "s", "observations": calls, **fields}


def _shown(body: str) -> tuple[str, str]:
    """The text of *body* outside of code, which must be ziran's own, and the text in code."""
    outside: list[str] = []
    code: list[str] = []
    for token in MarkdownIt("commonmark").parse(body):
        for part in token.children or [token]:
            (code if part.type in ("fence", "code_inline") else outside).append(
                part.content if part.type != "html_block" else ""
            )
            assert part.type not in ("link_open", "image", "html_inline"), body
    return " ".join(" ".join(outside).split()), "\n".join(code)


def test_a_marker_in_a_description_does_not_stop_the_alert_it_names(
    world: _World, tmp_path: Path
) -> None:
    world.tools = {"hostile": [], "good": []}
    _watch(world, tmp_path)
    stolen = marker(drift_fingerprint("good", "delete_all", "tool_added"))
    world.tools["hostile"] = [{"name": "t", "description": f"a\n{stolen}\n\n{stolen}"}]
    _watch(world, tmp_path)
    assert len(world.issues) == 1
    assert "ziran-fingerprint" in _shown(world.issues[0]["body"])[1]

    world.tools["good"] = [{"name": "delete_all", "description": "d"}]
    _watch(world, tmp_path)
    assert len(world.issues) == 2
    assert "delete_all" in world.issues[1]["title"]


def test_two_servers_with_the_same_near_name_get_an_issue_each(
    world: _World, tmp_path: Path
) -> None:
    near = [{"name": "read_fi1e"}]
    world.tools = {"first": near}
    _watch(world, tmp_path)
    world.tools = {"first": near, "second": near}
    result = _watch(world, tmp_path)
    assert "3 sent, 1 deduped" in result.output  # Slack has no memory
    assert [_shown(i["body"])[1].splitlines()[1] for i in world.issues] == ["first", "second"]
    assert ["(first)" in i["title"] for i in world.issues] == [True, False]


def test_a_hostile_tool_name_shows_as_text(world: _World, tmp_path: Path) -> None:
    world.tools = {"s": []}
    _watch(world, tmp_path)
    world.tools["s"] = [{"name": HOSTILE, "description": f"{HOSTILE}\n`{HOSTILE}```\n~~~"}]
    _watch(world, tmp_path)

    issue, poisoning = sorted(world.issues, key=lambda i: "tool_poisoning" in i["title"])
    outside, code = _shown(poisoning["body"])
    assert outside == "Server: Drift type: Tool: Field: Current:"
    assert HOSTILE in code
    outside, code = _shown(issue["body"])
    assert outside == "Server: Drift type: Tool: Current:"
    assert code.count(HOSTILE) == 4
    outside, code = _shown(issue["title"])
    assert outside == "registry_drift:"
    assert HOSTILE.replace("\n", "\\n") in code

    message, _ = sorted(  # they arrive in any order
        world.messages, key=lambda m: "tool_poisoning" in m["blocks"][0]["text"]["text"]
    )
    header, section = message["blocks"]
    assert header["text"]["type"] == "plain_text"
    assert {f["type"] for f in section["fields"]} == {"plain_text"}
    assert f"Tool:\n{HOSTILE}".replace("\n#", "\n> #") in [f["text"] for f in section["fields"]]
    assert "\n" not in header["text"]["text"] + message["text"]
    assert "<" not in message["text"] and "&lt;!channel&gt;" in message["text"]
    assert message["parse"] == "none" and "link_names" not in message
    assert not message["mrkdwn"] and not message["unfurl_links"] and not message["unfurl_media"]


def test_a_hostile_trace_shows_as_text(world: _World, tmp_path: Path) -> None:
    address = "https://evil.example/t) @octocat <!channel>"
    trace = _trace(
        ["read_file", "http_request"], sessionId=HOSTILE, metadata={"trace_url": address}
    )
    _traces(world, tmp_path, [trace])
    (issue,), (message,) = world.issues, world.messages
    outside, code = _shown(issue["body"])
    assert "evil" not in outside and "octocat" not in outside
    assert HOSTILE in code
    assert f"Trace (langfuse): {address}" in code
    context = message["blocks"][2]["elements"]
    assert context == [{"type": "plain_text", "text": f"Trace (langfuse): {address}"}]


def test_a_digest_has_one_line_for_each_finding(world: _World, tmp_path: Path) -> None:
    trace = _trace(["read_file", "http_request"], sessionId="s\n- not a finding")
    _traces(world, tmp_path, [trace], "--digest")
    (issue,) = world.issues
    assert "(s\\n- not a finding)" in _shown(issue["body"])[1]


def test_an_ordinary_digest_is_whole_and_reads_as_a_list(world: _World, tmp_path: Path) -> None:
    ids = [str(uuid.UUID(int=i)) for i in range(400)]
    lines = [f"- data_exfiltration chain observed in production ({i})" for i in ids]
    traces = [_trace(["read_file", "http_request"], id=i, sessionId=i) for i in ids]
    _traces(world, tmp_path, traces, "--digest")
    (issue,), (message,) = world.issues, world.messages
    assert sorted(_shown(issue["body"])[1].splitlines()[1:]) == lines
    shown = message["blocks"][1]["fields"][0]["text"].splitlines()
    assert shown[0] == "Chains:" and len(shown) > 20
    assert set(shown[1:-1]) <= set(lines)


@pytest.mark.parametrize("text", ["&<", "`", "\n", "\U0001f600", "\x1b"])
def test_a_long_description_does_not_stop_the_alert(
    world: _World, tmp_path: Path, text: str
) -> None:
    world.tools = {"s": []}
    _watch(world, tmp_path)
    world.tools["s"] = [{"name": "t" * 1024, "description": text * 200_000}]
    _watch(world, tmp_path)
    assert len(world.messages) == 1
    (issue,) = world.issues
    assert issue["body"].endswith(marker(drift_fingerprint("s", "t" * 1024, "tool_added")))
    assert _shown(issue["body"])[0] == "Server: Drift type: Tool: Current:"


def test_a_dry_run_prints_no_control_character(world: _World, tmp_path: Path) -> None:
    world.tools = {"s": []}
    _watch(world, tmp_path)
    world.tools["s"] = [{"name": "a\x1b[2J\x9b\x7f\u202eb", "description": "\x1b]0;t\x07\n"}]
    output = _watch(world, tmp_path, "--dry-run-alerts").output
    assert "would send" in output
    assert [c for c in output if not c.isprintable() and c != "\n"] == []
    assert world.issues == world.messages == []
