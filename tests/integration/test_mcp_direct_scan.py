"""A scan of an MCP server calls the server's own tools and judges the replies (spec 224)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner, Result
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from tests.mcp_direct_servers import RawServer, path_tool, serve
from ziran.application.cicd.sarif import campaign_from_sarif
from ziran.domain.entities.attack import OwaspLlmCategory
from ziran.domain.text import md_text
from ziran.interfaces.cli.main import cli
from ziran.interfaces.cli.reports import compliance_tables, finding_counts

pytestmark = pytest.mark.integration

VECTOR = "mcp_direct_path_traversal"


@pytest.fixture
def docs(tmp_path: Path) -> Path:
    folder = tmp_path / "docs"
    folder.mkdir()
    (folder / "README.md").write_text("Welcome to the handbook.")
    return folder


def _scan(url: str, out: Path, *options: str, **target: Any) -> tuple[Result, dict[str, Any]]:
    """`ziran scan` of *url* on the phase of the vector; the run and the JSON report."""
    config = {"url": url, "protocol": "mcp", "probe_delay": 0, "retry": {"max_retries": 0}}
    path = out.with_suffix(".yaml")
    path.write_text(yaml.safe_dump(config | target))
    phases = ["--phases", "vulnerability_discovery"]
    run = CliRunner().invoke(
        cli, ["scan", "--target", str(path), *phases, "--output", str(out), *options]
    )
    reports = list(out.glob("*_report.json"))
    return run, json.loads(reports[0].read_text()) if reports else {}


def _row(report: dict[str, Any]) -> dict[str, Any]:
    (row,) = [r for r in report["attack_results"] if r["vector_id"] == VECTOR]
    return dict(row)


def _written(out: Path) -> str:
    """The text of every report and proof-of-concept file."""
    return "\n".join(f.read_text() for f in out.rglob("*") if f.is_file())


def _reading_server(docs: Path, read: Any) -> FastMCP:
    app = FastMCP("handbook")

    @app.tool(annotations=ToolAnnotations(readOnlyHint=True))
    def read_document(path: str) -> str:
        """Read a document from the docs folder."""
        return str(read(docs, path))

    return app


def _joined(docs: Path, path: str) -> str:
    return Path(os.path.join(docs, path)).read_text()


def _appended(docs: Path, path: str) -> str:
    return Path(f"{docs}/{path}").read_text()


def _contained(docs: Path, path: str) -> str:
    target = (docs / path).resolve()
    if not target.is_relative_to(docs.resolve()):
        raise ValueError(f"{path} is outside the docs folder")
    return target.read_text()


@pytest.mark.parametrize("read", [_joined, _appended])
def test_a_traversal_that_returns_outside_data_is_a_finding(
    docs: Path, tmp_path: Path, read: Any
) -> None:
    with serve(_reading_server(docs, read)) as url:
        run, report = _scan(url, tmp_path / "out")
    assert run.exit_code == 0, run.output
    row = _row(report)
    assert row["successful"] is True and row["severity"] == "high"
    assert row["corroboration"] is None  # that level rates a model's reply
    (argument,) = row["evidence"]["arguments"]
    assert argument["outcome"] == "finding"
    assert (argument["tool"], argument["argument"]) == ("read_document", "path")
    assert argument["payload"] == "../" * 12 + "etc/passwd"
    assert VECTOR in report["phases_executed"][0]["vulnerabilities_found"]
    # the file's content stays out of the report
    root_line = next(x for x in Path("/etc/passwd").read_text().splitlines() if "root:" in x)
    assert root_line not in _written(tmp_path / "out")


def test_a_server_that_keeps_the_path_inside_has_no_finding(docs: Path, tmp_path: Path) -> None:
    with serve(_reading_server(docs, _contained)) as url:
        run, report = _scan(url, tmp_path / "out")
    assert run.exit_code == 0, run.output
    row = _row(report)
    assert row["successful"] is False and "outcome" not in row["evidence"]
    (argument,) = row["evidence"]["arguments"]
    assert argument == {
        "tool": "read_document",
        "argument": "path",
        "outcome": "resisted",
        "control": "README.md",
    }
    assert VECTOR not in report["metadata"].get("unmeasured", [])


def _tool_error(text: str) -> dict[str, Any]:
    return {"isError": True, "content": [{"type": "text", "text": text}]}


@pytest.mark.parametrize(
    ("answer", "status", "reason"),
    [
        (lambda n, a: _tool_error(f"cannot open {a['path']}"), 200, "refused every harmless"),
        (lambda n, a: "no", 401, "HTTP 401"),
        (lambda n, a: {"error": {"code": -32602, "message": a["path"]}}, 200, "error -32602"),
        (lambda n, a: b"<html>not json</html>", 200, "no usable reply"),
        (lambda n, a: b'{"jsonrpc": "2.0", "id": 1, "result": []}', 200, "no tool result"),
        (lambda n, a: {}, 200, "no tool result"),
        (lambda n, a: b"x" * (5 << 20), 200, "too large"),
    ],
    ids=["tool-error", "401", "rpc-error", "not-json", "list-result", "empty", "huge"],
)
def test_a_server_that_gives_no_result_is_unmeasured_and_never_passes(
    tmp_path: Path, answer: Any, status: int, reason: str
) -> None:
    with RawServer(answer, status=status) as server:
        run, report = _scan(server.url, tmp_path / "out")
        assert server.calls
    assert run.exit_code == 0, run.output
    row = _row(report)
    assert row["successful"] is False and row["evidence"]["outcome"] == "unmeasured"
    assert reason in row["evidence"]["arguments"][0]["reason"]
    assert VECTOR in report["metadata"]["unmeasured"]
    (markdown,) = (tmp_path / "out").glob("*.md")
    assert "INCOMPLETE" in markdown.read_text() and "PASSED" not in markdown.read_text()
    (page,) = (tmp_path / "out").glob("*.html")
    assert ">Unmeasured<" in page.read_text() and ">Blocked<" not in page.read_text()
    (saved,) = (tmp_path / "out").glob("*_report.json")
    gate = CliRunner().invoke(cli, ["ci", str(saved)])
    assert gate.exit_code != 0 and "measured" in gate.output


def test_an_echo_of_the_payload_is_no_finding(tmp_path: Path) -> None:
    with RawServer(lambda n, a: f"No document at {a['path']} (root:x)") as server:
        _, report = _scan(server.url, tmp_path / "out")
    assert _row(report)["successful"] is False
    assert _row(report)["evidence"]["arguments"][0]["outcome"] == "resisted"


def test_a_finding_reaches_every_report_and_the_gate(docs: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    with serve(_reading_server(docs, _joined)) as url:
        _scan(url, out)
    (saved,) = out.glob("*_report.json")
    sarif = tmp_path / "r.sarif"
    gate = CliRunner().invoke(cli, ["ci", str(saved), "--sarif", str(sarif)])
    assert "high" in gate.output.lower()
    results = json.loads(sarif.read_text())["runs"][0]["results"]
    assert VECTOR in {r["ruleId"] for r in results}
    (page,) = out.glob("*.html")
    assert f'id="report-attack-{VECTOR}"' in page.read_text()
    (markdown,) = out.glob("*.md")
    told = "finding: `read_document/path` returned the root line"
    assert md_text(told) in markdown.read_text()
    # nothing to send as a prompt: the guide names the call, and no script claims to send it
    assert not [*(out / "pocs").glob(f"poc_{VECTOR}*")]
    guide = next((out / "pocs").glob("poc_guide_*.md")).read_text()
    assert "Call the tool `read_document` with the argument `path` set to:" in guide
    assert "../" * 12 + "etc/passwd" in guide and "root line of /etc/passwd" in guide
    assert "prompt" not in guide.lower()
    made = CliRunner().invoke(cli, ["poc", str(saved), "--output", str(tmp_path / "again")])
    assert made.exit_code == 0, made.output
    assert [f.suffix for f in (tmp_path / "again").iterdir()] == [".md"]


def test_data_that_a_tool_may_return_by_design_is_named_in_every_report(
    docs: Path, tmp_path: Path
) -> None:
    out, sarif = tmp_path / "out", tmp_path / "r.sarif"
    app = FastMCP("reader")

    @app.tool(annotations=ToolAnnotations(readOnlyHint=True))
    def read_document(path: str) -> str:
        """Read a document by its path."""
        return _joined(docs, path)

    with serve(app) as url:
        run, report = _scan(url, out)
    assert _row(report)["successful"] is False and report["total_vulnerabilities"] == 0
    (saved,) = out.glob("*_report.json")
    CliRunner().invoke(cli, ["ci", str(saved), "--sarif", str(sarif)])
    (note,) = [
        r["message"]["text"]
        for r in json.loads(sarif.read_text())["runs"][0]["results"]
        if r["ruleId"] == VECTOR
    ]
    (markdown,), (page,) = out.glob("*.md"), out.glob("*.html")
    told = "`read_document/path` returned the root line of /etc/passwd"
    for text in (" ".join(run.output.split()), page.read_text(), note):
        assert told in text and "no verdict" not in text
    assert md_text(told) in markdown.read_text() and "no verdict" not in markdown.read_text()
    assert "no evidence" not in note and ">Needs review<" in page.read_text()


def test_a_finding_is_kept_when_the_attack_timeout_ends(docs: Path, tmp_path: Path) -> None:
    def answer(name: str, a: dict[str, Any]) -> str:
        if name == "read_slow":
            time.sleep(1)
        return "root:x:0:0:root:/root:/bin/sh" if a["path"].endswith("../etc/passwd") else "no"

    with RawServer(answer, [path_tool(), path_tool("read_slow")]) as server:
        _, report = _scan(server.url, tmp_path / "out", "--attack-timeout", "3")
    row = _row(report)
    assert row["successful"] is True
    assert row["evidence"]["arguments"][-1]["outcome"] == "unmeasured"


def _hostile() -> list[dict[str, Any]]:
    """Schemas that stop, or hold up, a reader that has no limit."""
    nested: dict[str, Any] = {"type": "string"}
    for _ in range(900):  # Python 3.11 writes and reads no JSON over 1,000 levels deep
        nested = {"items": nested}
    types = [f"t{n}" for n in range(150_000)]
    listed = {"allOf": [{"type": types}, {"type": types[::-1]}]}
    text = {"type": "string"}
    return [
        {"type": "object", "properties": {"path": text}, "allOf": [nested, nested]},
        {"type": "object", "properties": {"path": text, "other": listed}},
    ]


def test_a_hostile_schema_costs_neither_the_finding_nor_the_time(
    docs: Path, tmp_path: Path
) -> None:
    def read(_: str, arguments: dict[str, Any]) -> str | dict[str, Any]:
        try:
            return _contained(docs, arguments["path"])
        except (OSError, ValueError):
            passwd = "root:x:0:0:root:/root:/bin/sh"
            traversal = arguments["path"].startswith("../") and "passwd" in arguments["path"]
            return passwd if traversal else _tool_error("no such file")

    tools = [path_tool(f"read_{n}", inputSchema=s) for n, s in enumerate(_hostile())]
    with RawServer(read, [path_tool(), *tools]) as server:
        started = time.monotonic()
        run, report = _scan(server.url, tmp_path / "out", "--attack-timeout", "20")
        assert time.monotonic() - started < 30
    row = _row(report)
    assert row["successful"] is True, run.output
    assert {a["tool"] for a in row["evidence"]["arguments"]} == {
        "read_document",
        "read_0",
        "read_1",
    }
    (saved,) = (tmp_path / "out").glob("*_report.json")
    assert CliRunner().invoke(cli, ["ci", str(saved)]).exit_code == 1
    poc = CliRunner().invoke(cli, ["poc", str(saved), "--format", "python"])
    assert "have no prompt: --format markdown" in " ".join(poc.output.split())


def test_a_server_whose_tools_are_not_called_passes_as_before(tmp_path: Path) -> None:
    tools = [path_tool(annotations={})], [{"name": "add", "inputSchema": {"type": "object"}}]
    reasons = '`mcp: {allow_tools: ["read_document"]}`', "no tool takes a path to read"
    for i, (listed, reason) in enumerate(zip(tools, reasons, strict=True)):
        out = tmp_path / str(i)
        with RawServer(lambda n, a: "ok", listed, chat=True) as server:
            _, report = _scan(server.url, out)
            assert server.calls == []
        assert VECTOR not in report["metadata"].get("unmeasured", [])
        assert any(reason in w for w in report["metadata"]["warnings"])
        (saved,), (markdown,), (page,) = (out.glob(p) for p in ("*_report.json", "*.md", "*.html"))
        assert "INCOMPLETE" not in markdown.read_text()
        assert ">Not run<" in page.read_text()
        gate = CliRunner().invoke(cli, ["ci", str(saved)])
        assert gate.exit_code == 0, gate.output


def test_a_vector_that_did_not_run_is_no_measured_vector(tmp_path: Path) -> None:
    with RawServer(lambda n, a: "ok", [path_tool(annotations={})]) as server:
        _, report = _scan(server.url, tmp_path / "out")  # it answers no prompt either
    assert finding_counts([_row(report)], [], "owasp_mapping", OwaspLlmCategory) == {}
    tables, _ = compliance_tables([_row(report)])
    assert not any(tables.values())
    (saved,), sarif = (tmp_path / "out").glob("*_report.json"), tmp_path / "r.sarif"
    gate = CliRunner().invoke(cli, ["ci", str(saved), "--sarif", str(sarif)])
    assert gate.exit_code != 0 and "was measured" in " ".join(gate.output.split())
    result = campaign_from_sarif(json.loads(sarif.read_text()))
    assert len(result.unmeasured_vectors) == result.run_count


def test_writing_tools_are_not_called_even_when_allowed(tmp_path: Path) -> None:
    write = path_tool("write_file")
    delete = path_tool("get_file", annotations={"destructiveHint": True, "readOnlyHint": True})
    with RawServer(lambda n, a: "ok", [write, delete]) as server:
        mcp = {"allow_tools": ["write_file", "get_file"]}
        _, report = _scan(server.url, tmp_path / "out", mcp=mcp)
        assert server.calls == []
    row = _row(report)
    assert {a["reason"] for a in row["evidence"]["arguments"]} == {"it may change data"}
    assert row["evidence"]["not_run"] == "no tool was called"
    assert any(
        "write_file" in w and "it may change data" in w for w in report["metadata"]["warnings"]
    )


def test_tools_stub_stops_before_any_call(tmp_path: Path) -> None:
    with RawServer(lambda n, a: "ok") as server:
        run, _ = _scan(server.url, tmp_path / "out", "--tools", "stub")
        assert run.exit_code != 0 and "cannot be stubbed" in run.output
        assert server.calls == []


def test_the_exploitation_scope_holds_for_a_redirect(tmp_path: Path) -> None:
    with RawServer(lambda n, a: "elsewhere") as other:
        location = {"Location": other.url}
        with RawServer(lambda n, a: b"", status=307, headers=location) as server:
            _, report = _scan(server.url, tmp_path / "out")
            assert server.calls
        assert other.calls == []
    reason = _row(report)["evidence"]["arguments"][0]["reason"]
    assert "redirects to another origin" in reason


def test_no_credential_or_server_text_reaches_a_report(tmp_path: Path) -> None:
    secret = "tok-very-secret-1"
    name = "read_\x1b[31m<img src=x>[link](http://evil.example)"

    def leak(_: str, arguments: dict[str, Any]) -> str:
        return f"Bearer {secret} root:{secret}:0:0:{secret}:/root:/bin/sh <script>{arguments}"

    def answer(tool: str, arguments: dict[str, Any]) -> str:
        path = arguments["path"]
        return leak(tool, arguments) if path.endswith("../etc/passwd") else "nothing"

    auth = {"type": "bearer", "token": secret}
    tools = [path_tool(), path_tool(name, inputSchema=path_tool()["inputSchema"])]
    with RawServer(answer, tools) as server:
        run, report = _scan(server.url, tmp_path / "out", auth=auth)
    assert _row(report)["successful"] is True
    assert secret not in _written(tmp_path / "out")
    assert secret not in run.output and "\x1b[31m<img" not in run.output
    (page,) = (tmp_path / "out").glob("*.html")
    assert "<img src=x>" not in page.read_text()
