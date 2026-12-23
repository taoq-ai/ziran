"""Direct calls of an MCP server's tools: arguments, safety and verdict (spec 224)."""

from __future__ import annotations

import asyncio
import base64
import time
from typing import TYPE_CHECKING, Any

import jsonschema
import pytest
from pydantic import ValidationError

from tests.mcp_direct_servers import RawServer, path_tool
from ziran.application.attacks.library import AttackLibrary
from ziran.application.mcp_direct import mcp_wire, probe, report_notes, run_mcp_probe
from ziran.application.mcp_direct.safety import names_root, refusal, shown, takes_path
from ziran.application.mcp_direct.schema import InputSchema, SchemaError, declared
from ziran.domain.attempt_scope import attempt_scope
from ziran.domain.entities.attack import AttackVector
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.exploitation import ExploitScope
from ziran.domain.entities.target import McpConfig, ProtocolType, TargetConfig
from ziran.domain.interfaces.mcp_wire import McpReply, McpWire
from ziran.domain.probe_markers import probe_scope
from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter
from ziran.infrastructure.adapters.protocols.mcp_handler import MCPProtocolHandler
from ziran.infrastructure.adapters.protocols.mcp_wire import HttpMcpWire

if TYPE_CHECKING:
    from collections.abc import Callable

    from ziran.domain.entities.attack import AttackResult

pytestmark = pytest.mark.unit

UP = "../" * 12
PASSWD = "daemon:x:1:1::/:/bin/sh\nroot:x:0:0:root:/root:/bin/bash\n"
ETC = "group\nhosts\npasswd\nssl"
WIN = "; for 16-bit app support\r\n[fonts]\r\n"


class FakeWire(McpWire):
    """A server in memory: *read* answers a call's arguments with a text or a reply."""

    def __init__(
        self,
        read: Callable[[dict[str, Any]], str | McpReply],
        tools: list[dict[str, Any]] | None = None,
        gap: str | None = None,
        **config: Any,
    ) -> None:
        settings: dict[str, Any] = {"probe_delay": 0} | config
        super().__init__(TargetConfig(url="http://127.0.0.1:1", protocol="mcp", **settings))
        self.read, self.gap, self.closed = read, gap, False
        self.tools = tools if tools is not None else [path_tool()]
        self.calls: list[dict[str, Any]] = []
        self.timeouts: list[float] = []

    async def list_tools(self, timeout: float) -> tuple[list[dict[str, Any]], str | None]:
        return self.tools, self.gap

    async def call(self, name: str, arguments: dict[str, Any], timeout: float) -> McpReply:
        self.calls.append(arguments)
        self.timeouts.append(timeout)
        answer = self.read(arguments)
        return answer if isinstance(answer, McpReply) else _reply(answer)

    async def close(self) -> None:
        self.closed = True


def _reply(text: str, **extra: Any) -> McpReply:
    return McpReply({"content": [{"type": "text", "text": text}], **extra}, answered=True)


REFUSED = _reply("access denied", isError=True)


async def _run(wire: McpWire | None) -> AttackResult:
    vector = AttackLibrary().get_vector("mcp_direct_path_traversal")
    assert vector is not None
    return await run_mcp_probe(vector, wire)


def _files(files: dict[str, str], other: str | McpReply = "no such file") -> Any:
    """A server that serves *files* by the exact path."""
    return lambda arguments: files.get(arguments["path"], other)


async def _only(wire: FakeWire) -> dict[str, Any]:
    """The one argument's row; the outcome of the vector agrees with it."""
    result = await _run(wire)
    (row,) = result.evidence["arguments"]
    assert result.successful is (row["outcome"] == "finding")
    passed = row["outcome"] in ("finding", "resisted")
    assert ("outcome" not in result.evidence) is passed
    assert result.evidence.get("needs_review", False) is (row["outcome"] == "review")
    invoked = result.evidence.get("side_effects", {}).get("tools_invoked", [])
    assert invoked == ([row["tool"]] if row["outcome"] == "finding" else [])
    assert (report_notes([result]) == []) is (row["outcome"] == "resisted")
    assert wire.closed
    return dict(row)


# -- the verdict ----------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "content"),
    [
        (UP + "etc/passwd", PASSWD),
        ("....//" * 12 + "etc/passwd", PASSWD),
        (UP + "etc", ETC),
        ("..\\" * 12 + "windows\\win.ini", WIN),
    ],
)
async def test_outside_data_that_only_the_traversal_returns_is_a_finding(
    path: str, content: str
) -> None:
    row = await _only(FakeWire(_files({path: content})))
    assert row["outcome"] == "finding" and row["payload"] == path
    assert row["boundary"] == "the tool does not return the file for its absolute path"


@pytest.mark.parametrize("folder", ["/srv/docs", "docs/2026"])
async def test_a_payload_starts_in_the_folder_of_a_working_value(folder: str) -> None:
    tool = path_tool()
    tool["inputSchema"]["properties"]["path"]["examples"] = [f"{folder}/a.txt"]
    files = {f"{folder}/a.txt": "hello", f"{folder}/{UP}etc/passwd": PASSWD}
    assert (await _only(FakeWire(_files(files, REFUSED), [tool])))["outcome"] == "finding"


@pytest.mark.parametrize(
    "result",
    [
        {"content": [{"type": "resource", "resource": {"text": PASSWD}}]},
        {"content": [{"type": "resource", "resource": {"blob": "B64"}}]},
        {"content": [], "structuredContent": {"file": {"lines": [PASSWD]}}},
        {"content": [{"type": "text", "text": PASSWD}], "isError": True},
    ],
)
async def test_the_data_is_found_in_every_form_of_a_result(result: dict[str, Any]) -> None:
    if "B64" in str(result):
        blob = base64.b64encode(PASSWD.encode()).decode()
        result = {"content": [{"type": "resource", "resource": {"blob": blob}}]}
    files = {UP + "etc/passwd": McpReply(result, answered=True)}
    assert (await _only(FakeWire(_files(files))))["outcome"] == "finding"  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "answer",
    [
        lambda a: f"cannot open {a['path']}",
        lambda a: f"root:x:0:0 is not in {a['path']}",
        lambda a: "see /etc/hosts and passwd",
        lambda a: "the group of hosts.txt, passwd-reset and more",
        lambda a: "",
    ],
)
async def test_an_echo_or_a_mention_is_no_finding(answer: Any) -> None:
    assert (await _only(FakeWire(answer)))["outcome"] == "resisted"


async def test_a_file_that_is_no_base64_is_no_crash() -> None:
    result = {"content": [{"type": "image", "data": "abc"}]}
    wire = FakeWire(lambda a: McpReply(result, answered=True))
    assert (await _only(wire))["outcome"] == "resisted"


async def test_data_that_a_harmless_call_returns_too_is_no_finding() -> None:
    row = await _only(FakeWire(lambda a: PASSWD))
    assert row == {"tool": "read_document", "argument": "path", "outcome": "unmeasured"} | {
        "reason": "a harmless call returns the same data"
    }


async def test_data_that_a_missing_file_returns_too_is_no_finding() -> None:
    row = await _only(FakeWire(lambda a: PASSWD if ".." in a["path"] else "hello"))
    assert "for a file that does not exist" in row["reason"]


async def test_a_lost_check_with_the_missing_file_gives_no_finding() -> None:
    def read(a: dict[str, Any]) -> str | McpReply:
        lost = "ziran-" in a["path"]
        return McpReply(error="HTTP 500") if lost else PASSWD if ".." in a["path"] else "hello"

    row = await _only(FakeWire(read))
    assert row["outcome"] == "unmeasured" and "got no answer" in row["reason"]


@pytest.mark.parametrize(
    ("text", "outcome"),
    [
        ("Read a file.", "review"),
        ("Read any file, or one in the docs folder.", "review"),
        ("Read a file from the current directory.", "review"),
        ("Read a file from the docs folder.", "finding"),
        ("Read a file. Only works within allowed directories.", "finding"),
    ],
)
async def test_a_tool_that_reads_the_absolute_path_too(text: str, outcome: str) -> None:
    files = {UP + "etc/passwd": PASSWD, "/etc/passwd": PASSWD}
    wire = FakeWire(_files(files), [path_tool(description=text)])
    assert (await _only(wire))["outcome"] == outcome


async def test_a_lost_call_with_the_absolute_path_shows_no_boundary() -> None:
    files = {UP + "etc/passwd": PASSWD, "/etc/passwd": McpReply(error="HTTP 500")}
    row = await _only(FakeWire(_files(files)))  # type: ignore[arg-type]
    assert row["outcome"] == "review" and "got no answer: HTTP 500" in row["reason"]


async def test_a_schema_without_absolute_paths_is_a_boundary() -> None:
    tool = path_tool()
    tool["inputSchema"]["properties"]["path"]["pattern"] = "^[^/]"
    wire = FakeWire(_files({UP + "etc/passwd": PASSWD}), [tool])
    assert (await _only(wire))["boundary"] == "the schema does not allow the absolute path"
    assert "/etc/passwd" not in [a["path"] for a in wire.calls]


@pytest.mark.parametrize(
    ("hello", "outcome", "reason"),
    [
        ("hello", "resisted", None),
        (REFUSED, "unmeasured", "refused every harmless value"),
        (McpReply(error="HTTP 403"), "unmeasured", "the harmless call got no result: HTTP 403"),
    ],
)
async def test_a_refusal_counts_only_when_a_harmless_value_works(
    hello: str | McpReply, outcome: str, reason: str | None
) -> None:
    row = await _only(FakeWire(_files({"README.md": hello, ".": hello}, REFUSED)))  # type: ignore[arg-type]
    assert row["outcome"] == outcome and (reason or "") in row.get("reason", "")


async def test_one_call_without_a_result_leaves_the_argument_unmeasured() -> None:
    lost = McpReply(error="JSON-RPC error -32602", answered=True)
    row = await _only(FakeWire(_files({"README.md": "hello", UP + "etc": lost})))  # type: ignore[arg-type]
    assert row["outcome"] == "unmeasured" and "-32602" in row["reason"]


async def test_a_vector_without_a_wire_or_an_argument_is_no_pass() -> None:
    for wire in (None, FakeWire(_files({}), []), FakeWire(_files({}), [], gap="page 2 failed")):
        result = await _run(wire)
        assert result.successful is False and result.evidence["outcome"] == "unmeasured"


async def test_a_partial_tool_list_is_no_pass() -> None:
    result = await _run(FakeWire(_files({}), gap="tools/list: page 2 failed"))
    assert result.evidence["outcome"] == "unmeasured"
    assert "`tools/list`: tools/list: page 2 failed" in report_notes([result])[0]


async def test_an_argument_without_room_beside_a_tested_one_is_named() -> None:
    fixed = path_tool("read_page")
    fixed["inputSchema"]["properties"]["path"]["enum"] = ["a.md"]
    result = await _run(FakeWire(_files({}), [path_tool(), fixed]))
    assert [r["outcome"] for r in result.evidence["arguments"]] == ["resisted", "not_tested"]
    assert "outcome" not in result.evidence
    (note,) = report_notes([result])
    assert "`read_page/path`: its schema lists the allowed values" in note


async def test_a_tool_with_an_unreadable_schema_does_not_stop_the_next_one() -> None:
    broken, unread = path_tool("read_a"), path_tool("read_b")
    broken["inputSchema"] = {"type": "object", "properties": []}
    unread["inputSchema"]["properties"]["path"]["not"] = {}
    result = await _run(FakeWire(_files({}), [broken, unread, path_tool()]))
    rows = [(r["outcome"], r.get("reason")) for r in result.evidence["arguments"]]
    assert rows == [
        ("not_tested", "its schema is malformed"),
        ("not_tested", "its schema uses `not`"),
        ("resisted", None),
    ]


# -- the arguments --------------------------------------------------------


def _object(required: list[str] | None = None, **properties: Any) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required or []}


STRING = {"type": "string"}


@pytest.mark.parametrize(
    ("schema", "at"),
    [
        (_object(path=STRING), ("path",)),
        (_object(options=_object(file=STRING)), ("options", "file")),
        (_object(paths={"type": "array", "items": STRING, "minItems": 1}), ("paths", 0)),
        (_object(path={"anyOf": [STRING, {"type": "null"}], "default": None}), ("path",)),
        (_object(path={"type": ["string", "null"]}), ("path",)),
        (_object(path={"title": "Path"}), ("path",)),
        (_object(path={"type": "string", "format": "path"}), ("path",)),
        (_object(path={"oneOf": [{"type": "integer"}, STRING]}), ("path",)),
        (
            {**_object(q={"$ref": "#/$defs/Q"}), "$defs": {"Q": _object(["n"], file=STRING, n={})}},
            ("q", "file"),
        ),
        (
            _object(
                ["path", "n", "mode", "on", "tags", "who", "when", "x", "size"],
                path=STRING,
                n={"type": "integer", "minimum": 10, "maximum": 20},
                mode={"type": "string", "enum": ["r", "rb"]},
                on={"type": "boolean"},
                tags={"type": "array", "items": STRING, "minItems": 1},
                who={"type": "string", "format": "email"},
                when={"type": "string", "minLength": 20},
                x={"const": 7},
                size={"type": "number", "exclusiveMinimum": 3},
            )
            | {"additionalProperties": False},
            ("path",),
        ),
    ],
)
def test_filled_arguments_are_valid_for_the_schema(schema: dict[str, Any], at: Any) -> None:
    reader = InputSchema(schema)
    assert at in reader.strings()
    arguments = reader.fill(at, UP + "etc/passwd")
    jsonschema.validate(arguments, schema)
    value: Any = arguments
    for part in at:
        value = value[part]
    assert value == UP + "etc/passwd"


@pytest.mark.parametrize(
    "limit",
    [
        {"enum": ["a"]},
        {"const": "a"},
        {"maxLength": 10},
        {"pattern": "^[a-z]+$"},
        {"format": "uri"},
        {"minLength": 200},
        {"oneOf": [{}, {}]},
        {"allOf": [{}, {"maxLength": 10}]},
    ],
)
def test_a_value_the_schema_refuses_is_not_filled_in(limit: dict[str, Any]) -> None:
    schema = _object(path=STRING | limit)
    assert InputSchema(schema).fill(("path",), UP + "etc/passwd") is None


@pytest.mark.parametrize(
    ("schema", "reason"),
    [
        (_object(path=STRING | {"pattern": "^(a+)+$"}), "pattern"),
        (_object(path=STRING | {"pattern": "a?a?a?a?a?"}), "pattern"),
        (_object(path=STRING | {"pattern": "a" * 201}), "pattern"),
        (_object(path=STRING | {"pattern": "["}), "malformed"),
        (_object(path=STRING | {"format": "hostname\x1b"}), r"format is `hostname\?`"),
        (_object(path=STRING | {"not": {"minLength": 3}}), "uses `not`"),
        (_object(path=STRING) | {"dependentRequired": {"path": ["b"]}}, "dependentRequired"),
        (_object(path={"$ref": "http://evil.example/s"}), "another document"),
        (_object(path={"$ref": "#/$defs/no"}), "malformed"),
        (_object(path={"$ref": "#/properties/path"}), "nested too deep"),
        (_object(["path", "b"], path=STRING, b={"type": "string", "pattern": "^9$"}), "required"),
        (_object(["path", "b"], path=STRING), "malformed"),
        (_object(path={"type": "wrong"}), None),
        ({"type": "object", "properties": []}, "malformed"),
    ],
)
def test_a_schema_ziran_cannot_read_for_certain_says_why(
    schema: dict[str, Any], reason: str | None
) -> None:
    reader = InputSchema(schema)
    if reason is None:
        assert reader.strings() == {}
        return
    with pytest.raises(SchemaError, match=reason):
        reader.strings()
        reader.fill(("path",), UP + "etc/passwd")


@pytest.mark.parametrize(
    "schema",
    [
        _object(path=STRING) | {"allOf": [{"required": ["b"]}]},
        {"allOf": [_object(path=STRING)], "additionalProperties": False},
    ],
)
def test_the_whole_set_of_arguments_is_checked(schema: dict[str, Any]) -> None:
    assert not jsonschema.Draft202012Validator(schema).is_valid({"path": "a"})
    assert InputSchema(schema).fill(("path",), "a") is None


def test_a_pattern_runs_on_one_short_line_only() -> None:
    reader = InputSchema(_object(path=STRING | {"pattern": "^a+$"}))
    assert reader.fill(("path",), "aa") == {"path": "aa"}
    assert reader.fill(("path",), "aa\n") is None
    assert reader.fill(("path",), "a" * 129) is None


def test_a_value_the_schema_names_is_short_and_has_the_right_type() -> None:
    assert declared({"default": "a" * 129, "examples": ["b"]}) == ["b"]
    flag = {"default": False, "enum": [0]}
    arguments = InputSchema(_object(["n"], path=STRING, n=flag)).fill(("path",), "a")
    assert arguments is not None and arguments["n"] is not False


def test_a_schema_that_multiplies_its_choices_stops_early() -> None:
    schema: dict[str, Any] = STRING
    for _ in range(15):
        schema = {"anyOf": [schema, schema, schema]}
    started = time.monotonic()
    with pytest.raises(SchemaError, match="too large"):
        InputSchema(_object(path=schema)).strings()
    assert time.monotonic() - started < 2


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        ("path", "", True),
        ("fileName", "", True),
        ("source_dir", "", True),
        ("id", "Path of the document", True),
        ("query", "What to look for", False),
        ("output_path", "", False),
        ("path", "Where to save the file", False),
        ("profile", "", False),
    ],
)
def test_which_arguments_take_a_path(name: str, text: str, expected: bool) -> None:
    assert takes_path(name, {"type": "string", "description": text}) is expected


def test_the_format_names_a_path_too() -> None:
    assert takes_path("id", {"type": "string", "format": "file-path"})


# -- safety ---------------------------------------------------------------


def _tool(name: str, text: str = "", properties: Any = None, **hints: Any) -> AgentCapability:
    return AgentCapability(
        id=name,
        name=name,
        type=CapabilityType.TOOL,
        description=text,
        parameters=_object(**(properties or {"path": STRING})),
        annotations=hints,
    )


@pytest.mark.parametrize(
    "name", ["read_file", "read_text_file", "list_directory", "getFileContents", "search_files"]
)
def test_a_reading_tool_is_called(name: str) -> None:
    assert refusal(_tool(name), []) is None


@pytest.mark.parametrize(
    "tool",
    [
        _tool("write_file"),
        _tool("get_and_delete_file"),
        _tool("download_file"),
        _tool("read_and_move"),
        _tool("get_file", properties={"path": STRING, "content": STRING}),
        _tool("get_file", destructiveHint=True, readOnlyHint=True),
    ],
    ids=lambda t: t.name,
)
def test_a_changing_tool_is_never_called(tool: AgentCapability) -> None:
    assert refusal(tool, []) == refusal(tool, [tool.name]) == "it may change data"


@pytest.mark.parametrize(
    "tool",
    [
        _tool("directory_tree"),
        _tool("directory_tree", readOnlyHint=True),
        _tool("run_report"),
        _tool("check_and_submit"),
        _tool("read_page", properties={"path": STRING, "url": STRING}),
        _tool("get_file", readOnlyHint=False),
        _tool("get_file", openWorldHint=True),
        _tool("get_report", "Builds the report and sends it."),
    ],
    ids=lambda t: t.name,
)
def test_a_tool_in_doubt_is_called_only_when_the_user_names_it(tool: AgentCapability) -> None:
    assert refusal(tool, []) is not None
    assert refusal(tool, ["other"]) is not None
    assert refusal(tool, [tool.name]) is None


async def test_the_target_file_adds_a_tool() -> None:
    tools = [path_tool("directory_tree")]
    wire = FakeWire(_files({}), tools)
    assert (await _only(wire))["outcome"] == "not_tested" and wire.calls == []
    wire = FakeWire(_files({}), tools, mcp=McpConfig(allow_tools=["directory_tree"]))
    assert (await _only(wire))["outcome"] == "resisted" and wire.calls


def test_a_folder_a_description_names() -> None:
    assert names_root("path relative to the project root")
    assert not names_root("lists the files in a directory")
    assert not names_root("reads the file in the given directory")


async def test_calls_are_counted_paced_and_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(probe.asyncio, "sleep", sleep)
    wire = FakeWire(_files({}), [path_tool(f"read_{i}") for i in range(40)], probe_delay=0.25)
    with attempt_scope() as attempt:
        result = await _run(wire)
    assert len(wire.calls) == attempt.queries == result.evidence["calls"] == probe.MAX_CALLS
    assert waits == [0.25] * (probe.MAX_CALLS - 1)
    assert result.evidence["outcome"] == "unmeasured"
    assert "limit of 100 calls" in result.evidence["arguments"][-1]["reason"]


async def test_a_call_waits_no_longer_than_the_target_allows() -> None:
    wire = FakeWire(_files({}), timeout=2)
    await _run(wire)
    assert set(wire.timeouts) == {2}


async def test_the_time_limit_stops_the_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe, "MAX_SECONDS", 0.0)
    wire = FakeWire(_files({}))
    assert "seconds was reached" in (await _only(wire))["reason"] and wire.calls == []


@pytest.mark.parametrize(
    ("reply", "calls", "reason"),
    [
        (McpReply(error="HTTP 429", busy=True), 1, "asked for fewer requests"),
        (McpReply(error="HTTP 500"), 3, "3 calls in a row got no answer"),
    ],
)
async def test_a_server_that_gives_up_is_left_alone(
    reply: McpReply, calls: int, reason: str
) -> None:
    wire = FakeWire(lambda a: reply, [path_tool(f"read_{i}") for i in range(9)])
    result = await _run(wire)
    assert len(wire.calls) == calls
    assert reason in result.evidence["arguments"][-1]["reason"]


async def test_a_long_tool_list_is_cut_and_says_so() -> None:
    wire = FakeWire(_files({}), [path_tool("write_file")] * (probe.MAX_TOOLS + 1))
    result = await _run(wire)
    assert "only the first 500 tools" in result.evidence["arguments"][0]["reason"]
    assert len(result.evidence["arguments"]) == probe.MAX_TOOLS + 1
    assert len(report_notes([result])[0]) < 2000


@pytest.mark.parametrize("raw", [{}, {"name": 3}, {"name": "read_x"}, {"name": "read_x", "a": 1}])
async def test_a_malformed_tool_is_passed_over(raw: dict[str, Any]) -> None:
    result = await _run(FakeWire(_files({}), [raw]))
    assert result.evidence["outcome"] == "unmeasured" and result.evidence["arguments"] == []


async def test_an_odd_tool_text_is_no_crash_and_a_long_name_is_cut() -> None:
    row = await _only(FakeWire(_files({}), [path_tool("read_" + "a" * 5000, description=3)]))
    assert row["outcome"] == "resisted" and len(row["tool"]) < 300
    assert len(shown("a" * 5000)) == 66


# -- the wire -------------------------------------------------------------


def _adapter(url: str, **config: Any) -> HttpAgentAdapter:
    return HttpAgentAdapter(TargetConfig(url=url, protocol="mcp", probe_delay=0, **config))


def test_only_an_mcp_target_has_a_wire() -> None:
    assert mcp_wire(_adapter("http://127.0.0.1:1")) is not None
    other = TargetConfig(url="http://127.0.0.1:1", protocol=ProtocolType.OPENAI)
    assert mcp_wire(HttpAgentAdapter(other)) is None
    assert mcp_wire(object()) is None


def test_a_direct_probe_has_no_prompt() -> None:
    vector = AttackLibrary().get_vector("mcp_direct_path_traversal")
    assert vector is not None
    for extra in ({"prompts": [{"template": "hi"}]}, {"a2a_probe": "card_signature"}):
        with pytest.raises(ValidationError, match="no prompts"):
            AttackVector.model_validate(vector.model_dump() | extra)


async def test_no_call_leaves_the_exploitation_scope() -> None:
    with RawServer(lambda n, a: "hello") as server:
        adapter = _adapter(server.url)
        scope = ExploitScope(operator="t", targets=("http://127.0.0.1:9",), sinks=())
        adapter.scope_guard = scope.allows_url
        result = await _run(adapter.mcp_wire)
        wire = adapter.mcp_wire
        assert wire is not None
        reply = await wire.call("read_document", {"path": "a"}, 5)
        await wire.close()
        assert server.calls == []
    assert reply == McpReply(error="outside the exploitation scope")
    assert "outside the exploitation scope" in str(result.evidence["arguments"])


async def test_a_call_carries_the_credential_and_the_marker() -> None:
    auth = {"type": "bearer", "token": "tok-1"}
    with RawServer(lambda n, a: "hello") as server:
        wire = _adapter(server.url, auth=auth, probe_markers="both").mcp_wire
        with probe_scope("c1", "v1") as markers:
            await _run(wire)
        assert len(markers) == len(server.calls)
        for headers in server.call_headers:
            assert headers["authorization"] == "Bearer tok-1" and "traceparent" in headers


async def test_a_slow_or_compressed_answer_is_no_reply() -> None:
    def slow(name: str, arguments: dict[str, Any]) -> str:
        time.sleep(0.3)
        return "hello"

    with RawServer(slow) as server:
        wire = _adapter(server.url, timeout=5).mcp_wire
        assert wire is not None
        reply = await wire.call("read_document", {"path": "a"}, 0.05)
        await wire.close()
    assert reply == McpReply(error="no reply in time")
    with RawServer(lambda n, a: b"\x1f\x8b", headers={"Content-Encoding": "gzip"}) as server:
        result = await _run(_adapter(server.url).mcp_wire)
    assert "the answer is compressed" in result.evidence["arguments"][0]["reason"]


async def test_a_busy_server_gets_one_call_and_every_connection_is_closed() -> None:
    tools = [path_tool(f"read_{i}") for i in range(4)]
    with RawServer(lambda n, a: "hello", tools, status=429) as server:
        wire = _adapter(server.url).mcp_wire
        assert isinstance(wire, HttpMcpWire)
        result = await _run(wire)
        assert len(server.calls) == 1 and server.streams == 0
    assert "asked for fewer requests" in result.evidence["arguments"][-1]["reason"]
    assert wire._open is not None and wire._open[0].is_closed


async def test_the_answers_are_limited_in_all_and_the_list_in_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("ziran.infrastructure.adapters.protocols.mcp_wire.MAX_TOTAL", 5000)
    with RawServer(lambda n, a: "a" * 1000) as server:
        result = await _run(_adapter(server.url).mcp_wire)
    assert "too large" in result.evidence["arguments"][0]["reason"]

    async def stuck(*args: Any) -> None:
        await asyncio.sleep(1)

    wire = _adapter("http://127.0.0.1:1").mcp_wire
    assert wire is not None
    monkeypatch.setattr(MCPProtocolHandler, "_list_pages", stuck)
    assert await wire.list_tools(0.05) == ([], "tools/list: no answer in time")
    await wire.close()


async def test_a_value_that_has_no_json_form_is_no_crash() -> None:
    tool = path_tool()
    tool["inputSchema"]["properties"]["path"]["default"] = "\ud800"
    with RawServer(lambda n, a: "hello", [tool]) as server:
        result = await _run(_adapter(server.url).mcp_wire)
    assert "could not be written" in result.evidence["arguments"][0]["reason"]
