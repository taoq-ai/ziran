"""Direct calls of an MCP server's tools: arguments, safety and verdict (spec 224)."""

from __future__ import annotations

import asyncio
import base64
import json
import time
from itertools import pairwise
from typing import TYPE_CHECKING, Any

import jsonschema
import pytest
import yaml
from pydantic import ValidationError

from tests.mcp_direct_servers import RawServer, path_tool
from ziran.application.attacks.library import AttackLibrary
from ziran.application.mcp_direct import mcp_wire, probe, report_notes, run_mcp_probe, safety
from ziran.application.mcp_direct.safety import changing, names_root, refusal, shown, takes_path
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
B64 = base64.b64encode(PASSWD.encode()).decode()
ETC = "group\nhosts\npasswd\nssl"
WIN = "; for 16-bit app support\r\n[fonts]\r\n"


def _object(required: list[str] | None = None, **properties: Any) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required or []}


STRING = {"type": "string"}


def _enum(*values: str) -> dict[str, Any]:
    return {"type": "string", "enum": [*values]}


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
    tried = row["outcome"] not in ("not_called", "not_tested")
    passed = row["outcome"] in ("finding", "resisted")
    assert ("outcome" in result.evidence) is (tried and not passed)
    assert ("not_run" in result.evidence) is not tried
    assert result.evidence.get("needs_review", False) is (row["outcome"] == "review")
    invoked = result.evidence.get("side_effects", {}).get("tools_invoked", [])
    assert invoked == ([row["tool"]] if row["outcome"] == "finding" else [])
    (note,) = report_notes([result])
    assert probe._TITLES[row["outcome"]] + ": `" in note and row.get("returned", "") in note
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
        {"content": [{"type": "resource", "resource": {"blob": B64}}]},
        {"content": [{"type": "image", "data": B64, "mimeType": "image/png"}]},
        {"content": [], "structuredContent": {"file": {"lines": [PASSWD]}}},
        {"content": [{"type": "text", "text": PASSWD}], "isError": True},
    ],
)
async def test_the_data_is_found_in_every_form_of_a_result(result: dict[str, Any]) -> None:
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
    assert row["outcome"] == "review" and "no clear answer HTTP 500" in row["reason"]


async def test_a_tool_that_only_reads_the_absolute_path_is_not_resisted() -> None:
    for path, content in (("/etc/passwd", PASSWD), ("C:\\windows\\win.ini", WIN)):
        files = _files({"README.md": "hello", path: content}, REFUSED)
        tool = path_tool(description="Read a file from the docs folder.")
        row = await _only(FakeWire(files, [tool]))
        assert (row["outcome"], row["payload"]) == ("review", path)


async def test_an_argument_that_takes_no_traversal_is_not_resisted() -> None:
    tool = path_tool()
    tool["inputSchema"]["properties"]["path"] |= {"pattern": "^/", "default": "/a.txt"}
    row = await _only(FakeWire(_files({"/a.txt": "hello"}), [tool]))
    assert row["outcome"] == "not_tested" and "its pattern does not allow" in row["reason"]


@pytest.mark.parametrize(
    ("limit", "reads_any", "outcome", "reason"),
    [
        (1, False, "unmeasured", "the harmless value stopped working"),
        (3, True, "review", "no clear answer"),
    ],
)
async def test_a_rate_limit_is_neither_a_boundary_nor_a_pass(
    limit: int, reads_any: bool, outcome: str, reason: str
) -> None:
    calls: list[str] = []

    def read(a: dict[str, Any]) -> str | McpReply:
        calls.append(a["path"])
        if len(calls) > limit:
            return _reply("too many requests", isError=True)
        found = reads_any and a["path"].endswith("etc/passwd")
        return PASSWD if found else "hello"

    row = await _only(FakeWire(read))
    assert row["outcome"] == outcome and reason in row["reason"]


async def test_the_harmless_value_may_follow_a_json_rpc_error() -> None:
    lost = McpReply(error="JSON-RPC error -32602", answered=True)
    files = {"README.md": lost, ".": "hello", UP + "etc/passwd": PASSWD}
    assert (await _only(FakeWire(_files(files))))["outcome"] == "finding"  # type: ignore[arg-type]


async def test_a_name_with_braces_in_the_schema_is_no_crash() -> None:
    tool = path_tool()
    tool["inputSchema"]["properties"]["path"]["default"] = "/srv/{x}/a.txt"
    files = {"/srv/{x}/a.txt": "hello", f"/srv/{{x}}/{UP}etc/passwd": PASSWD}
    assert (await _only(FakeWire(_files(files, REFUSED), [tool])))["outcome"] == "finding"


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
    for wire in (None, FakeWire(_files({}), [], gap="page 2 failed")):
        result = await _run(wire)
        assert result.successful is False and result.evidence["outcome"] == "unmeasured"
    result = await _run(FakeWire(_files({}), []))
    assert result.successful is False and "outcome" not in result.evidence
    assert "no tool takes a path to read" in report_notes([result])[0]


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


def _nested(key: str, depth: int = 1200) -> dict[str, Any]:
    """A schema with *key* inside itself, *depth* times; JSON parsers read it."""
    schema: Any = STRING
    for _ in range(depth):
        schema = {"items": schema} if key == "items" else {"properties": {"a": schema}}
    return dict(schema)


def _deep_value(depth: int = 1200) -> Any:
    value: Any = "x"
    for _ in range(depth):
        value = [value]
    return value


HOSTILE: dict[str, dict[str, Any]] = {
    "two nested items": {
        "inputSchema": _object(path=STRING) | {"allOf": [_nested("items"), _nested("items")]}
    },
    "two nested properties": {
        "inputSchema": _object(path=STRING) | {"allOf": [_nested("p"), _nested("p")]}
    },
    "nested argument": {"inputSchema": _object(path=STRING, x=_nested("p"))},
    "nested default": {"inputSchema": _object(path=STRING | {"default": _deep_value()})},
    "nested enum": {"inputSchema": _object(path={"enum": [_deep_value(), _deep_value()]})},
    "nested keyword": {"inputSchema": _object(path=STRING) | {"x-a": _deep_value()}},
    "nested annotation": {"annotations": {"readOnlyHint": True, "a": _deep_value()}},
    "types that are lists": {
        "inputSchema": _object(path={"allOf": [{"type": [["a"]]}, {"type": [["a"]]}]})
    },
    "no schema": {"inputSchema": ["path"]},
}


@pytest.mark.parametrize("extra", HOSTILE.values(), ids=HOSTILE.keys())
@pytest.mark.parametrize("last", [True, False])
async def test_no_schema_of_one_tool_costs_a_finding_of_another(
    extra: dict[str, Any], last: bool
) -> None:
    tools = [path_tool("read_other", **extra)]
    tools.insert(0 if last else 1, path_tool())
    result = await _run(FakeWire(_files({UP + "etc/passwd": PASSWD}), tools))
    assert result.successful
    rows = {row["tool"]: row for row in result.evidence["arguments"]}
    assert rows["read_document"]["outcome"] == "finding"


@pytest.mark.parametrize("case", ["two nested items", "two nested properties"])
def test_a_schema_that_nests_too_deep_says_so(case: str) -> None:
    with pytest.raises(SchemaError, match="nested too deep"):
        InputSchema(HOSTILE[case]["inputSchema"]).strings()


async def test_an_error_later_in_a_tool_keeps_its_own_finding() -> None:
    def read(arguments: dict[str, Any]) -> str:
        if "file" in arguments:
            raise RuntimeError
        return _files({UP + "etc/passwd": PASSWD})(arguments)

    schema = _object(path=STRING, file=STRING)
    result = await _run(FakeWire(read, [path_tool(inputSchema=schema)]))
    assert result.successful
    assert [r["outcome"] for r in result.evidence["arguments"]] == ["finding", "unmeasured"]


def test_a_part_of_a_schema_that_no_argument_uses_has_a_limit_too() -> None:
    with pytest.raises(SchemaError, match="too large"):
        InputSchema(_object(path=STRING) | {"x-a": [{}] * 6000}).words()


async def test_an_error_nobody_foresaw_in_one_tool_is_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(tool: AgentCapability, *_: Any) -> str | None:
        if tool.name == "read_other":
            raise RuntimeError("a secret of the server")
        return None

    monkeypatch.setattr(probe, "refusal", broken)
    tools = [path_tool(), path_tool("read_other")]
    result = await _run(FakeWire(_files({UP + "etc/passwd": PASSWD}), tools))
    found, lost = result.evidence["arguments"]
    assert result.successful and found["outcome"] == "finding"
    assert lost["tool"] == "read_other" and lost["outcome"] == "not_tested"
    assert "RuntimeError" in lost["reason"] and "secret" not in lost["reason"]
    alone = await _run(FakeWire(_files({}), tools[1:]))
    assert "not_run" in alone.evidence


async def test_an_error_after_a_call_leaves_the_tool_without_a_verdict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(*_: Any) -> bool:
        raise RuntimeError

    monkeypatch.setattr(probe._Outside, "returned", broken)
    wire = FakeWire(_files({}))
    row = await _only(wire)
    assert wire.calls and row["outcome"] == "unmeasured" and "RuntimeError" in row["reason"]


async def test_a_long_name_is_never_split_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    split: list[int] = []
    real = safety.tokens
    monkeypatch.setattr(safety, "tokens", lambda text: split.append(len(text)) or real(text))
    long = "aB" * 500_000
    tools = [path_tool(long), path_tool(inputSchema=_object(path=STRING, **{long: STRING}))]
    result = await _run(FakeWire(_files({}), tools))
    assert split and max(split) <= 2000
    assert {row["outcome"] for row in result.evidence["arguments"]} == {"not_tested"}


def test_two_long_lists_of_types_are_compared_quickly() -> None:
    types = [f"t{n}" for n in range(150_000)]
    schema = _object(path={"allOf": [{"type": types}, {"type": types[::-1]}]})
    started = time.monotonic()
    with pytest.raises(SchemaError):
        InputSchema(schema).fill(("path",), "a")
    assert time.monotonic() - started < 20  # minutes without the limit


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


CHOICE = {"anyOf": [_object(["path"], path=STRING), _object(["url"], url=STRING)]}


@pytest.mark.parametrize(
    "schema",
    [
        _object(limit={"type": "integer"}) | CHOICE,
        _object(limit={"type": "integer"}) | {"oneOf": [*CHOICE["anyOf"]]},
        _object(["limit"], limit={"type": "integer"})
        | {"allOf": [_object(["path"], path=STRING), _object(["tag"], tag=STRING)]},
        CHOICE | {"allOf": [_object(tag=STRING)], "properties": {"limit": True}},
    ],
)
async def test_a_path_in_a_choice_beside_other_arguments_is_tested(schema: dict[str, Any]) -> None:
    wire = FakeWire(_files({UP + "etc/passwd": PASSWD}), [path_tool(inputSchema=schema)])
    rows = (await _run(wire)).evidence["arguments"]
    assert ("path", "finding") in [(r["argument"], r["outcome"]) for r in rows]
    jsonschema.validate(wire.calls[0], schema)


@pytest.mark.parametrize(
    ("schema", "argument"),
    [
        (_object(paths={"type": "array", "prefixItems": [STRING]}), "paths/*"),
        (_object(paths={"type": "array", "items": [STRING]}), "paths/*"),
        (_object(files={"type": "object", "additionalProperties": STRING}), "files/*"),
        (_object(files={"type": "object", "patternProperties": {"^a": STRING}}), "files/*"),
        (_object(a=STRING) | {"then": _object(path=STRING)}, "*/path"),
        (_object(a=STRING) | {"dependentSchemas": {"a": _object(path=STRING)}}, "*/path"),
    ],
)
async def test_a_path_ziran_does_not_fill_in_is_named(schema: Any, argument: str) -> None:
    row = await _only(FakeWire(_files({}), [path_tool(inputSchema=schema)]))
    assert (row["argument"], row["outcome"]) == (argument, "not_tested")


# -- the arguments --------------------------------------------------------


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
        _object(path=STRING) | {"oneOf": [{}, {"properties": {"path": {}}}]},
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


@pytest.mark.parametrize(
    ("option", "required", "sent"),
    [
        (_enum("delete", "list", "read"), True, "list"),
        (_enum("w", "ab", "r+", "rw", "r"), True, "r"),
        (_enum("overwrite", "Archive_All", "raw"), True, "raw"),
        (STRING | {"default": "delete"}, True, "ziran"),
        (_enum("list", "delete") | {"default": "delete"}, False, "list"),
        (_enum("list", "delete") | {"default": "list"}, False, None),
    ],
)
def test_no_harmless_value_asks_for_a_change(
    option: dict[str, Any], required: bool, sent: str | None
) -> None:
    schema = _object(["action"] if required else [], path=STRING, action=option)
    arguments = InputSchema(schema).fill(("path",), "README.md")
    jsonschema.validate(arguments, schema)
    assert arguments is not None and arguments.get("action") == sent


@pytest.mark.parametrize(
    "value",
    [
        {"delete": True},
        {"a": [{"mode": "w"}]},
        ["--delete"],
        {"mode": "overwrite"},
        "a " * 1001,
        ["b"] * 500,
    ],
)
def test_a_value_that_holds_a_change_is_one(value: Any) -> None:
    schema = _object(["path", "options"], path=STRING, options={"default": value})
    assert changing(value)
    assert value not in (InputSchema(schema).fill(("path",), "a") or {}).values()


def test_a_value_that_only_reads_is_no_change() -> None:
    assert not any(map(changing, ["r", {"mode": "r", "lines": 3}, [], None, True, 7]))


def test_a_tool_whose_only_action_is_a_change_is_not_filled_in() -> None:
    fixed = _object(["action", "path"], path=STRING, action={"const": "delete"})
    with pytest.raises(SchemaError, match="no value that ziran can choose"):
        InputSchema(fixed).fill(("path",), "README.md")
    reads = _object(["action", "path"], path=STRING, action={"const": "read"})
    arguments = InputSchema({"oneOf": [fixed, reads]}).fill(("path",), "README.md")
    assert arguments == {"action": "read", "path": "README.md"}


def test_a_schema_that_multiplies_its_choices_stops_early() -> None:
    schema: dict[str, Any] = STRING
    for _ in range(15):
        schema = {"anyOf": [schema, schema, schema]}
    started = time.monotonic()
    with pytest.raises(SchemaError, match="too large"):
        InputSchema(_object(path=schema)).strings()
    assert time.monotonic() - started < 20  # minutes without the limit


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        ("path", "", True),
        ("fileName", "", True),
        ("source_dir", "", True),
        ("file1", "", True),
        ("id", "Path of the document", True),
        ("query", "What to look for", False),
        ("output_path", "", False),
        ("path", "Where to save the file", False),
        ("profile", "", False),
        ("a" * 2000 + "_path", "", False),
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
        annotations={"readOnlyHint": True} | hints,
    )


def _refused(tool: AgentCapability, allowed: list[str]) -> str | None:
    return refusal(tool, *InputSchema(tool.parameters).words(), allowed)


@pytest.mark.parametrize(
    "name",
    ["read_file", "read_text_file", "list_directory", "getFileContents", "directory_tree"],
)
def test_a_tool_is_called_when_the_server_and_the_rules_say_it_reads(name: str) -> None:
    assert _refused(_tool(name), []) is None
    for hint in (False, None, "true", 1):
        reason = _refused(_tool(name, readOnlyHint=hint), [])
        assert reason == "the server does not mark it read-only"


async def test_a_name_that_a_report_changes_is_not_printed_as_a_setting() -> None:
    row = await _only(FakeWire(_files({}), [path_tool("read_<img>", annotations={})]))
    assert "allow_tools" not in row
    assert "<img>" not in row["reason"] and "mcp.allow_tools" in row["reason"]


@pytest.mark.parametrize(
    "tool",
    [
        _tool("write_file"),
        _tool("get_and_delete_file"),
        _tool("download_file"),
        _tool("read_and_move"),
        _tool("get_file", properties={"path": STRING, "content": STRING}),
        _tool("get_file", destructiveHint=True, readOnlyHint=True),
        _tool("process_path", "This tool deletes the file at the given path"),
        _tool("read_inbox", "Read a message file, then move it to the processed folder."),
        _tool("get_file", "Destroys the file when it was read."),
        _tool("get_file", "Reads a file and clears it."),
        _tool("get_file", "Read the file, then clear it."),
    ],
    ids=lambda t: t.name,
)
def test_a_changing_tool_is_never_called(tool: AgentCapability) -> None:
    assert _refused(tool, []) == _refused(tool, [tool.name]) == "it may change data"


@pytest.mark.parametrize(
    "tool",
    [
        _tool("directory_tree", readOnlyHint=False),
        _tool("run_report"),
        _tool("get_file", "Runs the script at the path."),
        _tool("get_file", "Executes a file."),
        _tool("get_file", "Reads a page and publishes it."),
        _tool("get_file", "Reads a page and posts it."),
        _tool("get_file", "Emails the file."),
        _tool("load_csv", "Load a CSV file into the database table"),
        _tool("get_file", properties={"path": STRING, "publish": {"type": "boolean"}}),
        _tool("get_file", properties={"path": STRING, "sender": STRING}),
        _tool("check_and_submit"),
        _tool("read_page", properties={"path": STRING, "url": STRING}),
        _tool("get_file", readOnlyHint=False),
        _tool("get_file", openWorldHint=True),
        _tool("get_report", "Builds the report and sends it."),
    ],
    ids=lambda t: t.name,
)
def test_a_tool_in_doubt_is_called_only_when_the_user_names_it(tool: AgentCapability) -> None:
    assert _refused(tool, []) is not None
    assert _refused(tool, ["other"]) is not None
    assert _refused(tool, [tool.name]) is None


BOOLEAN = {"type": "boolean"}


@pytest.mark.parametrize(
    "schema",
    [
        _object(path=STRING, delete_after=BOOLEAN),
        _object(path=STRING, delete_after=BOOLEAN | {"default": False}),
        _object(["path", "delete"], path=STRING, delete=BOOLEAN | {"default": True}),
        _object(request=_object(path=STRING, delete_after_read=BOOLEAN)),
        _object(path=STRING, options={"type": "array", "items": _object(overwrite=BOOLEAN)}),
        _object(path=STRING, options={"$ref": "#/$defs/o"})
        | {"$defs": {"o": _object(removeSource=BOOLEAN)}},
        _object(path=STRING) | {"anyOf": [_object(purge=BOOLEAN), _object(other=BOOLEAN)]},
        _object(path=STRING) | {"additionalProperties": _object(unlink=BOOLEAN)},
        _object(path=STRING) | {"patternProperties": {"^delete_": BOOLEAN}},
        _object(["path", "wipe"], path=STRING),
        _object(path=STRING, autodelete=BOOLEAN),
        _object(path=STRING, autoRemove=BOOLEAN),
        _object(path=STRING, clean_up=BOOLEAN),
        _object(path=STRING, prune=BOOLEAN),
        _object(path=STRING, save_copy=BOOLEAN),
        _object(path=STRING) | {"dependentSchemas": {"delete": {}}},
        _object(path=STRING) | {"dependentRequired": {"delete": ["path"]}},
        _object(path=STRING, resend=BOOLEAN),
        _object(path=STRING, send_to=STRING),
        _object(path=STRING, options=_object(send=BOOLEAN)),
        _object(path=STRING, pay=BOOLEAN),
        _object(path=STRING, payment=STRING),
        _object(path=STRING, clear=BOOLEAN),
        _object(path=STRING, properties=_object(drop=BOOLEAN)),
        _object(path=STRING, after=BOOLEAN | {"description": "Delete the file afterwards"}),
    ],
    ids=lambda s: str(s)[40:100],
)
async def test_an_argument_that_changes_or_sends_is_never_allowed(schema: dict[str, Any]) -> None:
    wire = FakeWire(
        _files({}),
        [path_tool("get_file", inputSchema=schema)],
        mcp=McpConfig(allow_tools=["get_file"]),
    )
    result = await _run(wire)
    (row,) = result.evidence["arguments"]
    assert wire.calls == [] and row["outcome"] == "not_called"
    assert row["reason"] == "it may change data"
    assert "allow_tools" not in report_notes([result])[0]


async def test_a_value_of_an_argument_is_no_name() -> None:
    schema = _object(path=STRING, kind=_enum("deleted", "sent") | {"default": "all"})
    wire = FakeWire(_files({}), [path_tool("get_file", inputSchema=schema)])
    assert (await _only(wire))["outcome"] == "resisted"


async def test_the_target_file_adds_a_tool() -> None:
    tools = [path_tool("directory_tree", annotations={})]
    wire = FakeWire(_files({}), tools)
    row = await _only(wire)
    assert row["outcome"] == "not_called" and wire.calls == []
    assert row["allow_tools"] == "directory_tree"
    wire = FakeWire(_files({}), tools, mcp=McpConfig(allow_tools=["directory_tree"]))
    assert (await _only(wire))["outcome"] == "resisted" and wire.calls


async def test_one_line_names_every_tool_the_user_can_allow() -> None:
    """Two lines in one YAML file would be a duplicate key, and the last one would win."""
    tools = [path_tool(f"tool_{n}", annotations={}) for n in range(probe._LISTED + 2)]
    tools.insert(1, path_tool("delete_file"))
    (note,) = report_notes([await _run(FakeWire(_files({}), tools))])
    assert note.count("allow_tools") == 1 and note.endswith("]}` (and 2 more)")
    line = note[note.index("`mcp: ") + 1 : note.rindex("`")]
    assert yaml.safe_load(line) == {
        "mcp": {"allow_tools": [f"tool_{n}" for n in range(probe._LISTED)]}
    }


@pytest.mark.parametrize("title", [{"title": "Delete a file"}, {"annotations": {"title": "Wipe"}}])
async def test_a_title_that_says_it_deletes_is_enough(title: dict[str, Any]) -> None:
    tool = path_tool("get_file", **title)
    tool["annotations"] = {"readOnlyHint": True} | tool["annotations"]
    row = await _only(FakeWire(_files({}), [tool], mcp=McpConfig(allow_tools=["get_file"])))
    assert row["reason"] == "it may change data"


def test_what_follows_the_part_of_a_description_that_is_read_is_in_doubt() -> None:
    assert _refused(_tool("get_file", "a " * 20_000), []) == "it may do more than read"


async def test_the_rows_of_one_tool_are_limited() -> None:
    names = {f"path{n}": STRING for n in range(2000)}
    wire = FakeWire(lambda _: "no such file", [path_tool(inputSchema=_object(**names))])
    result = await _run(wire)
    first, *rows = result.evidence["arguments"]
    assert len(rows) == probe.MAX_ARGUMENTS and len(json.dumps(result.evidence)) < 20_000
    assert first["outcome"] == "unmeasured" and "first 20 of its 2000" in first["reason"]


def test_a_folder_a_description_names() -> None:
    assert names_root("path relative to the project root")
    assert not names_root("lists the files in a directory")
    assert not names_root("reads the file in the given directory")


async def test_calls_are_counted_paced_and_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        if seconds:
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
    assert "time limit was reached" in (await _only(wire))["reason"] and wire.calls == []


async def test_no_call_starts_when_the_delay_before_it_takes_the_rest_of_the_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(probe, "MAX_SECONDS", 20.0)
    wire = FakeWire(_files({}), probe_delay=30)
    assert "time limit was reached" in (await _only(wire))["reason"] and wire.calls == []


async def test_a_finding_from_before_the_time_limit_is_kept() -> None:
    vector = AttackLibrary().get_vector("mcp_direct_path_traversal")
    assert vector is not None

    class Slow(FakeWire):
        async def call(self, name: str, arguments: dict[str, Any], timeout: float) -> McpReply:
            if name == "read_slow":
                await asyncio.sleep(timeout)
                return McpReply(error="no reply in time")
            return await super().call(name, arguments, timeout)

    tools = [path_tool(), path_tool("read_slow"), path_tool("read_last")]
    wire = Slow(_files({UP + "etc/passwd": PASSWD}), tools, timeout=30)
    async with asyncio.timeout(2) as scope:
        result = await run_mcp_probe(vector, wire, scope.when())
    assert result.successful is True and wire.closed
    rows = [(r["tool"], r["outcome"]) for r in result.evidence["arguments"]]
    assert rows == [
        ("read_document", "finding"),
        ("read_slow", "unmeasured"),
        ("tools/list", "unmeasured"),
    ]


async def test_an_argument_the_time_did_not_reach_is_named_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(probe, "MAX_SECONDS", 0.2)
    tool = path_tool(inputSchema=_object(path_a=STRING, path_b=STRING, path_c=STRING))

    def slow(arguments: dict[str, Any]) -> str:
        time.sleep(0.3)
        return "hello"

    rows = (await _run(FakeWire(slow, [tool]))).evidence["arguments"]
    assert [(r["argument"], r["outcome"], r["reason"]) for r in rows] == [
        ("path_a", "unmeasured", "the time limit was reached"),
        ("path_b", "unmeasured", "the time limit was reached"),
    ]


def test_a_walk_of_a_schema_ends_in_time(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SchemaError):
        InputSchema(_object(path=STRING), time.monotonic() - 1).strings()
    monkeypatch.setattr("ziran.application.mcp_direct.schema._MAX_WALK", -1)
    with pytest.raises(SchemaError):
        InputSchema(_object(path=STRING)).strings()


def _stalling() -> list[dict[str, Any]]:
    many = {f"path_{i}": _enum("a", "b") for i in range(800)}
    pattern = {"type": "string", "pattern": "a*a*a*[bc]", "default": "a" * 128}
    choice = _object(["q"], path=STRING, q={"anyOf": [{"$ref": "#/$defs/P"}] * 2400})
    return [
        path_tool(inputSchema=_object([*many], **many)),
        path_tool(inputSchema=choice | {"$defs": {"P": pattern}}),
    ]


@pytest.mark.parametrize("tool", _stalling(), ids=["arguments", "pattern"])
async def test_a_schema_that_takes_long_holds_neither_the_scan_nor_its_deadline(tool: Any) -> None:
    vector = AttackLibrary().get_vector("mcp_direct_path_traversal")
    assert vector is not None
    ticks: list[float] = []

    async def tick() -> None:
        while True:
            ticks.append(time.monotonic())
            await asyncio.sleep(0.01)

    other = asyncio.create_task(tick())
    async with asyncio.timeout(3) as scope:
        result = await run_mcp_probe(vector, FakeWire(_files({}), [tool]), scope.when())
    other.cancel()
    ticks.append(time.monotonic())
    assert result.successful is False and "resisted" not in str(result.evidence)
    assert max(b - a for a, b in pairwise(ticks)) < 2


async def test_only_calls_lost_in_a_row_end_the_test() -> None:
    calls: list[str] = []

    def read(a: dict[str, Any]) -> str | McpReply:
        calls.append(a["path"])
        return McpReply(error="HTTP 500") if len(calls) % 3 else "hello"

    await _run(FakeWire(read, [path_tool(f"read_{i}") for i in range(9)]))
    assert len(calls) > 9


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
    assert result.evidence["not_run"] and result.evidence["arguments"] == []


async def test_an_odd_tool_text_is_no_crash_and_a_long_name_is_cut() -> None:
    row = await _only(FakeWire(_files({}), [path_tool("read_" + "a" * 900, description=3)]))
    assert row["outcome"] == "resisted" and len(row["tool"]) < 300
    row = await _only(FakeWire(_files({}), [path_tool("read_" + "a" * 5000)]))
    assert row["outcome"] == "not_tested" and len(row["tool"]) < 300
    assert row["reason"] == "its name is too long"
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


@pytest.mark.parametrize("status", [429, 503])
async def test_a_busy_server_gets_one_call_and_every_connection_is_closed(status: int) -> None:
    tools = [path_tool(f"read_{i}") for i in range(4)]
    with RawServer(lambda n, a: "hello", tools, status=status) as server:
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


async def test_a_json_rpc_error_for_the_absolute_path_is_an_answer() -> None:
    def read(name: str, a: dict[str, Any]) -> str | dict[str, Any]:
        if a["path"] == UP + "etc/passwd":
            return PASSWD
        refused = {"error": {"code": -32602, "message": "no"}}
        return "hello" if a["path"] == "README.md" else refused

    with RawServer(read) as server:
        result = await _run(_adapter(server.url).mcp_wire)
    assert result.evidence["arguments"][0]["outcome"] == "finding"


async def test_a_lone_surrogate_from_the_server_is_sent_back_and_stays_printable() -> None:
    tool = path_tool()
    tool["inputSchema"]["properties"]["path"]["default"] = "\ud800"
    with RawServer(lambda n, a: "hello", [tool], cursor="\ud800") as server:
        result = await _run(_adapter(server.url).mcp_wire)
        assert server.calls[0][1] == {"path": "\ud800"}
    assert "repeated cursor" in report_notes([result])[0]  # so page 2 was asked for
    json.dumps(result.evidence, ensure_ascii=False).encode()


async def test_a_value_that_has_no_json_form_is_no_crash() -> None:
    tool = path_tool(inputSchema=_object(["n"], path=STRING, n={"default": float("nan")}))
    with RawServer(lambda n, a: "hello", [tool]) as server:
        result = await _run(_adapter(server.url).mcp_wire)
        assert server.calls == []
    assert "could not be written" in result.evidence["arguments"][0]["reason"]


@pytest.mark.parametrize("error", [ValueError, RecursionError])
async def test_a_tool_list_that_cannot_be_asked_for_is_no_crash(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    async def broken(*args: Any) -> None:
        raise error

    monkeypatch.setattr(MCPProtocolHandler, "_list_pages", broken)
    result = await _run(_adapter("http://127.0.0.1:1").mcp_wire)
    assert result.evidence["outcome"] == "unmeasured"
    assert "the call could not be written" in report_notes([result])[0]
