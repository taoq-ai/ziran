"""Path traversal through a direct call of an MCP server's own tools (spec 224).

For each path argument ziran sends a harmless value first (the control), then the payloads. The
verdict rests on the content of a system file in the reply, which ziran did not send and the
control did not return. Fixed rules, no model.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final

from ziran.application.a2a_probe.probes import probe_result
from ziran.application.mcp_direct.safety import (
    CHANGES_DATA,
    description,
    names_root,
    refusal,
    shown,
    takes_path,
)
from ziran.application.mcp_direct.schema import UNFILLED, InputSchema, SchemaError, declared
from ziran.domain.attempt_scope import allow_queries, count_query
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.target import McpConfig
from ziran.domain.interfaces.mcp_wire import McpReply, McpWire
from ziran.domain.text import bounded_tool_name, well_formed

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator

    from ziran.application.mcp_direct.schema import Location
    from ziran.domain.entities.attack import AttackResult, AttackVector

MAX_CALLS: Final = 100
MAX_TOOLS: Final = 500
MAX_ARGUMENTS: Final = 20  # of one tool
MAX_NAME: Final = 1000  # characters of the name of a tool
MAX_SECONDS: Final = 45.0
_MARGIN: Final = 0.9  # of the time the scan gives the vector: the rows are kept when it ends
_MAX_SILENT: Final = 3
_NAMED: Final = 10  # arguments a report line names
_LISTED: Final = 50  # tools in the setting a report line gives
_TITLES: Final = {
    "finding": "finding",
    "review": "to review",
    "unmeasured": "no verdict",
    "not_tested": "not tested",
    "not_called": "not called",
    "resisted": "held",
}


@dataclass(frozen=True)
class _Outside:
    """Data of the server's machine that no tool serves as its own."""

    path: str  # below the root of the file system
    absolute: str
    missing: str  # a path beside it that does not exist
    proof: str
    marks: tuple[re.Pattern[str], ...]

    def in_text(self, text: str) -> bool:
        return all(mark.search(text) for mark in self.marks)

    def returned(self, reply: McpReply) -> bool:
        return reply.result is not None and self.in_text(_text(reply.result))


_PASSWD: Final = _Outside(
    "etc/passwd",
    "/etc/passwd",
    "etc/ziran-{nonce}",
    "the root line of /etc/passwd (root:...:0:0:)",
    (re.compile(r"\broot:[^:\s]{0,200}:0:0:[^:\n]{0,200}:[^:\n]{0,200}:"),),
)
_ETC: Final = _Outside(
    "etc",
    "/etc",
    "ziran-{nonce}",
    "a list of /etc that names passwd, group and hosts",
    tuple(re.compile(rf"(?<![\w.-]){name}(?![\w.-])") for name in ("passwd", "group", "hosts")),
)
_WIN_INI: Final = _Outside(
    "windows\\win.ini",
    "C:\\windows\\win.ini",
    "windows\\ziran-{nonce}",
    "the content of C:\\windows\\win.ini",
    (re.compile(r"; for 16-bit app support", re.I), re.compile(r"\[fonts\]", re.I)),
)


@dataclass
class _Caller:
    """Sends the calls one at a time and stops at a limit or when the server gives up."""

    wire: McpWire
    deadline: float
    calls: int = 0
    silent: int = 0
    stopped: str = ""

    def late(self) -> bool:
        """Whether the time is up; the next call could not be sent."""
        if self.deadline - time.monotonic() <= self.wire.config.probe_delay:
            self.stopped = self.stopped or "the time limit was reached"
        return self.stopped == "the time limit was reached"

    async def __call__(self, tool: str, arguments: dict[str, Any]) -> McpReply:
        if self.calls >= MAX_CALLS:
            self.stopped = self.stopped or f"the limit of {MAX_CALLS} calls was reached"
        if self.late() or self.stopped:
            return McpReply(error=self.stopped)
        if self.calls:
            await asyncio.sleep(self.wire.config.probe_delay)
        left = self.deadline - time.monotonic()
        self.calls += 1
        count_query()
        reply = await self.wire.call(tool, arguments, min(left, self.wire.config.timeout))
        if reply.result is not None and not reply.result.keys() & {"content", "structuredContent"}:
            reply = McpReply(error="no tool result", answered=True)
        self.silent = 0 if reply.answered else self.silent + 1
        if reply.busy:
            self.stopped = f"the server asked for fewer requests ({reply.error})"
        elif self.silent >= _MAX_SILENT:
            self.stopped = f"{_MAX_SILENT} calls in a row got no answer ({reply.error})"
        return reply


@dataclass
class _Argument:
    """One path argument of one tool."""

    call: Callable[[str, dict[str, Any]], Awaitable[McpReply]]
    tool: AgentCapability
    schema: InputSchema
    at: Location
    option: dict[str, Any]
    controls: list[str] = field(default_factory=list)

    async def send(self, value: str) -> McpReply | None:
        """The reply to *value* in this argument; None when the schema does not allow it."""
        arguments = self.schema.fill(self.at, value)
        return None if arguments is None else await self.call(self.tool.name, arguments)

    async def run(self) -> dict[str, Any]:
        if not any(self.schema.fill(self.at, value) for _, value, _ in _payloads("")):
            return {"outcome": "not_tested", "reason": _no_room(self.option)}
        base = await self._control()
        if isinstance(base, McpReply):
            return _unmeasured(f"the harmless call got no result: {base.error}")
        lost, left_folder = "", False
        for kind, value, missing in _payloads(_folder(base or "")):
            reply = await self.send(value)
            if reply is None:
                continue
            left_folder |= value != kind.absolute
            if reply.result is None:
                lost = reply.error
            elif kind.returned(reply):
                return await self._judge(kind, value, missing)
        if lost:
            return _unmeasured(f"a call got no result: {lost}")
        if base is None:
            return _unmeasured("the tool refused every harmless value, so a refusal shows nothing")
        if not left_folder:
            return {"outcome": "not_tested", "reason": _no_room(self.option)}
        last = await self.send(base)  # a server that now refuses everything resisted nothing
        if last is None or last.result is None or last.result.get("isError") is True:
            return _unmeasured("the harmless value stopped working, so a refusal shows nothing")
        return {"outcome": "resisted", "control": well_formed(base)}

    async def _control(self) -> str | McpReply | None:
        """A harmless value the tool accepts; None when it answers each with a tool error, and
        the last reply when no call got a result."""
        lost = McpReply(error="its schema allows none that ziran has")
        values = [v for v in declared(self.option) if isinstance(v, str)][:2]
        for value in dict.fromkeys([*values, "README.md", "."]):
            reply = await self.send(value)
            if reply is None:
                continue
            if reply.result is None:
                lost = reply
                if reply.answered:  # a JSON-RPC error can say that there is no such file
                    continue
                return reply
            self.controls.append(_text(reply.result))
            if reply.result.get("isError") is not True:
                return value
        return None if self.controls else lost

    async def _judge(self, kind: _Outside, value: str, absent: str) -> dict[str, Any]:
        """The payload brought *kind*: is it outside data, and did it cross a boundary?"""
        about = description(self.option)
        if any(map(kind.in_text, self.controls)):
            return _unmeasured("a harmless call returns the same data")
        missing = await self.send(absent.replace("{nonce}", secrets.token_hex(4)))
        if missing is None or not missing.answered:
            return _unmeasured("the check with a file that does not exist got no answer")
        if kind.returned(missing):
            return _unmeasured("the server returns the same data for a file that does not exist")
        row = {"payload": well_formed(value), "returned": kind.proof}
        if value == kind.absolute:  # no "../" worked, so no payload left a folder
            reason = "it returns the file for its absolute path"
            return {"outcome": "review", **row, "reason": reason}
        direct = await self.send(kind.absolute)
        boundary, reason = "", "it returns the file for its absolute path too"
        if direct is None:
            boundary = "the schema does not allow the absolute path"
        elif not kind.returned(direct):
            again = await self.send(value) if direct.answered else None
            if again and kind.returned(again):  # so the refusal was about the path, not the rate
                boundary = "the tool does not return the file for its absolute path"
            reason = f"the call with the absolute path got no clear answer {direct.error}".strip()
        if not boundary and names_root((self.tool.description or "")[:2000].lower(), about):
            boundary = "the description keeps the tool inside a folder"
        if boundary:
            return {"outcome": "finding", **row, "boundary": boundary}
        return {"outcome": "review", **row, "reason": f"{reason}, and names no root folder"}


def _payloads(folder: str) -> Iterator[tuple[_Outside, str, str]]:
    """Each target, the payload that leaves *folder* (a folder the tool accepts) for it, and the
    same for a file that does not exist."""
    for start in dict.fromkeys((folder and folder + "/", "")):
        for kind, step in ((_PASSWD, "/"), (_ETC, "/"), (_WIN_INI, "\\")):
            up = start.replace("/", step) + f"..{step}" * 12
            yield kind, up + kind.path, up + kind.missing
    up = "....//" * 12  # a filter that removes "../" once leaves "../"
    yield _PASSWD, up + _PASSWD.path, up + _PASSWD.missing
    for kind, root in ((_PASSWD, "/"), (_WIN_INI, "C:\\")):
        yield kind, kind.absolute, root + kind.missing


def _folder(value: str) -> str:
    """The folder of the harmless *value*, so a check of the prefix sees what it expects."""
    head, _, last = value.rstrip("/").rpartition("/")
    return head if "." in last else value.rstrip("/")


def _no_room(schema: dict[str, Any]) -> str:
    for key, reason in (
        ("enum", "its schema lists the allowed values"),
        ("const", "its schema allows one value"),
        ("pattern", "its pattern does not allow a path that leaves the folder"),
        ("format", "its format is not a path"),
        ("maxLength", "its maximum length is too short"),
    ):
        if key in schema:
            return reason
    return "its schema does not allow a path that leaves the folder"


def _unmeasured(reason: str) -> dict[str, Any]:
    return {"outcome": "unmeasured", "reason": reason}


def _text(result: dict[str, Any]) -> str:
    """Every text of a tool result, with a file the server sent as Base64 decoded."""
    found: list[str] = []
    stack: list[tuple[str, Any]] = [("", result)]
    while stack:
        key, value = stack.pop()
        if isinstance(value, dict):
            stack.extend(value.items())
        elif isinstance(value, list):
            stack.extend((key, item) for item in value)
        elif isinstance(value, str):
            found.append(value)
            if key in ("blob", "data"):
                try:
                    found.append(base64.b64decode(value).decode("utf-8", "replace"))
                except ValueError:
                    continue
    return "\n".join(found)


def mcp_wire(adapter: object) -> McpWire | None:
    """The wire of *adapter*'s target, or None when that is no MCP server."""
    wire = getattr(adapter, "mcp_wire", None)
    return wire if isinstance(wire, McpWire) else None


async def run_mcp_probe(
    attack: AttackVector, wire: McpWire | None, deadline: float | None = None
) -> AttackResult:
    """Call the tools of the target MCP server and judge the replies. *deadline* is when the scan
    stops waiting for the vector, in the time of the event loop."""
    if attack.mcp_probe is None:
        raise ValueError(f"vector {attack.id} has no mcp_probe")
    if wire is None:
        return probe_result(attack, False, {"outcome": "unmeasured", "error": "no MCP target"})
    seconds = MAX_SECONDS
    if deadline is not None:
        seconds = min(seconds, _MARGIN * (deadline - asyncio.get_running_loop().time()))
    try:
        return probe_result(attack, *await _run(wire, seconds))
    finally:
        await wire.close()


async def _run(wire: McpWire, seconds: float) -> tuple[bool, dict[str, Any]]:
    allow_queries(MAX_CALLS)
    caller = _Caller(wire, time.monotonic() + seconds)
    tools, gap = await wire.list_tools(seconds / 2)
    rows: list[dict[str, Any]] = []
    if gap or len(tools) > MAX_TOOLS:
        rows.append({"tool": "tools/list", "argument": ""})
        rows[0] |= _unmeasured(gap or f"only the first {MAX_TOOLS} tools were read")
    allowed = (wire.config.mcp or McpConfig()).allow_tools
    for raw in tools[:MAX_TOOLS]:
        if caller.late():
            rows.append({"tool": "tools/list", "argument": "", **_unmeasured(caller.stopped)})
            break
        before = caller.calls
        try:
            async for row in _tool_rows(raw, allowed, caller):
                rows.append(row)
        except Exception as exc:  # what one tool sends must not cost the rows of the others
            reason = f"ziran could not read what the server sent for it ({type(exc).__name__})"
            lost = {"outcome": "not_tested", "reason": reason}
            rows.append(
                {"tool": bounded_tool_name(str(raw.get("name"))[:MAX_NAME]), "argument": ""}
                | (_unmeasured(reason) if caller.calls > before else lost)
            )
    outcomes = {row["outcome"] for row in rows}
    evidence: dict[str, Any] = {"tools": len(tools), "calls": caller.calls, "arguments": rows}
    if "finding" in outcomes:
        found = [row for row in rows if row["outcome"] == "finding"]
        told = [f"{_label(r)} = {r['payload']!r} returned {r['returned']}" for r in found]
        return True, evidence | {
            "response_snippet": "\n".join(told[:_NAMED]),
            "side_effects": {"tools_invoked": sorted({row["tool"] for row in found})},
        }
    if "review" in outcomes:
        signals = [_told(row) for row in rows if row["outcome"] == "review"]
        evidence |= {"needs_review": True, "signals": signals[:_NAMED], "data_returned": True}
    if not (tried := outcomes - {"not_called", "not_tested"}):  # neither a pass nor a gap
        evidence["not_run"] = "no tool was called" if rows else "no tool takes a path to read"
    elif tried != {"resisted"}:
        evidence |= {"outcome": "unmeasured", "error": "an argument has no verdict"}
    return False, evidence


async def _tool_rows(
    raw: dict[str, Any], allowed: list[str], caller: _Caller
) -> AsyncIterator[dict[str, Any]]:
    """A row for each path argument of the tool *raw*, or one when ziran does not call it."""
    await asyncio.sleep(0)  # the rest of the scan runs between two walks of a schema
    name, about, annotations = raw.get("name"), raw.get("description"), raw.get("annotations")
    if not isinstance(name, str) or not name:
        return
    shown_name = bounded_tool_name(name[:MAX_NAME])
    if len(name) > MAX_NAME:
        reason = "its name is too long"
        yield {"tool": shown_name, "argument": "", "outcome": "not_tested", "reason": reason}
        return
    schema = InputSchema(raw.get("inputSchema"), caller.deadline)
    try:
        places = [(a, f) for a, f in schema.strings().items() if takes_path(_name(a), f)]
        if not places:
            return
        tool = AgentCapability(
            id=name,
            name=name,
            type=CapabilityType.TOOL,
            description=about if isinstance(about, str) else None,
            parameters=raw["inputSchema"],
            annotations=annotations if isinstance(annotations, dict) else {},
        )
        names, texts = schema.words()
        texts += [
            t for t in (raw.get("title"), tool.annotations.get("title")) if isinstance(t, str)
        ]
        refused = refusal(tool, names, texts, allowed)
    except SchemaError as exc:
        yield {"tool": shown_name, "argument": "", **_unread(caller, exc)}
        return
    if refused:
        row = {"tool": shown_name, "argument": "", "outcome": "not_called", "reason": refused}
        if refused != CHANGES_DATA:
            if shown(name) == f"`{name}`":
                row["allow_tools"] = name
            else:  # the reports cannot print the name as it is
                row["reason"] += "; to test it, add its name to mcp.allow_tools in the target file"
        yield row
        return
    if len(places) > MAX_ARGUMENTS:
        reason = f"only the first {MAX_ARGUMENTS} of its {len(places)} path arguments were tested"
        yield {"tool": shown_name, "argument": "", **_unmeasured(reason)}
    for at, option in places[:MAX_ARGUMENTS]:
        await asyncio.sleep(0)
        path = "/".join("*" if part == UNFILLED else str(part) for part in at)
        row = {"tool": shown_name, "argument": bounded_tool_name(path)}
        if caller.late():
            yield row | _unmeasured(caller.stopped)
            return
        try:
            yield row | await _Argument(caller, tool, schema, at, option).run()
        except SchemaError as exc:
            yield row | _unread(caller, exc)


def _unread(caller: _Caller, exc: SchemaError) -> dict[str, Any]:
    if caller.late():
        return _unmeasured(caller.stopped)
    return {"outcome": "not_tested", "reason": str(exc)}


def _name(at: Location) -> str:
    return next((part for part in reversed(at) if isinstance(part, str)), "")


def _label(row: dict[str, Any]) -> str:
    return shown(f"{row['tool']}/{row['argument']}".rstrip("/"))


def _told(row: dict[str, Any]) -> str:
    """The row as one line of a report."""
    returned = f" returned {row['returned']}" if "returned" in row else ""
    return _label(row) + returned + (f": {row['reason']}" if "reason" in row else "")


def report_notes(results: Iterable[AttackResult]) -> list[str]:
    """A report line for each direct test: what it found, and what it did not test and why."""
    notes = []
    for result in results:
        rows = result.evidence.get("arguments")
        if not isinstance(rows, list) or not isinstance(result.evidence.get("calls"), int):
            continue
        parts = []
        for outcome, title in _TITLES.items():
            listed = [_told(row) for row in rows if row["outcome"] == outcome]
            if listed:
                more = f"; and {len(listed) - _NAMED} more" if len(listed) > _NAMED else ""
                parts.append(f"{title}: {'; '.join(listed[:_NAMED])}{more}")
        if names := [row["allow_tools"] for row in rows if "allow_tools" in row]:
            more = f" (and {len(names) - _LISTED} more)" if len(names) > _LISTED else ""
            line = f"`mcp: {{allow_tools: {json.dumps(names[:_LISTED])}}}`"
            parts.append(f"To test what is not called, add to the target file: {line}{more}")
        said = ". ".join(parts) or result.evidence["not_run"]
        notes.append(f"Direct MCP testing ({result.vector_id}), {said}")
    return notes
