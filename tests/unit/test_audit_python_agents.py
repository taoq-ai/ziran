"""Combinations of the tools of a Python agent in `ziran audit` (spec 229)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from tests.unit import audit_agent_cases as cases
from tests.unit.audit_agent_cases import TOOLS
from tests.unit.audit_agent_values import HANDED_BACK, HONEST, VALUES
from ziran.application.cicd.sarif import generate_audit_sarif
from ziran.application.knowledge_graph import chain_analyzer
from ziran.application.static_analysis import (
    python_agent_audit,
    python_imports,
    python_scopes,
)
from ziran.application.static_analysis.analyzer import (
    AnalysisReport,
    StaticAnalyzer,
    StaticFinding,
)
from ziran.application.static_analysis.python_agents import find_agents
from ziran.application.static_analysis.python_names import decode_python, parse_python
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit
FIXTURES = Path(__file__).parents[1] / "fixtures" / "audit_agents"
DESK = '\nAgent(name="Desk", tools=[read_note, share])\n'
UNKNOWN = '\nAgent(name="Desk", tools=load())\n'
MANY = ", ".join(f'"t{i}"' for i in range(120))  # more names than one analysis takes


def _rows(tmp_path: Path, source: str) -> list[StaticFinding]:
    path = tmp_path / "agent.py"
    path.write_text(source, encoding="utf-8")
    return [f for f in StaticAnalyzer().analyze_file(path) if f.check_id in ("CC001", "LT001")]


def _exfiltration(rows: list[StaticFinding]) -> set[tuple[str, tuple[str, ...]]]:
    return {
        (r.agent or "", r.tools)
        for r in rows
        if r.tier == "evidenced" and "exfil" in (r.vulnerability_type or "")
    }


def _audit(*args: str) -> tuple[int, dict[str, Any]]:
    result = CliRunner().invoke(cli, ["audit", *args, "--format", "json"])
    return result.exit_code, json.loads(result.stdout)


# ── The command ──────────────────────────────────────────────────────


def test_audit_reports_a_private_file_that_can_be_sent(tmp_path: Path) -> None:
    """The acceptance scenario; the file would end the audit if it was imported."""
    path = tmp_path / "desk.py"
    path.write_text(TOOLS + DESK + "\nraise SystemExit(9)\n")
    code, doc = _audit(str(path))
    assert code == 1
    row = next(r for r in doc["findings"] if r["rule"] == "CC001")
    assert (row["agent"], row["tools"], row["severity"]) == (
        "Desk",
        ["read_note", "share"],
        "critical",
    )
    assert (row["file"], row["line"]) == (str(path), 18)
    assert row["message"] == (
        "Agent 'Desk': data_exfiltration via "
        "read_note (read_file, line 11) -> share (http_request, line 16)"
    )


@pytest.mark.parametrize("name", ["", "desk.py"])
@pytest.mark.parametrize("options", [(), ("--severity", "critical")])
def test_an_unread_agent_is_named_and_does_not_fail_the_audit(
    tmp_path: Path, name: str, options: tuple[str, ...]
) -> None:
    (tmp_path / "desk.py").write_text(TOOLS + UNKNOWN)
    args = ["audit", str(tmp_path / name), *options]
    result = CliRunner().invoke(cli, args, env={"COLUMNS": "400"})
    assert result.exit_code == 0
    assert "CC001  │" not in result.stdout
    assert result.stdout.count("Agent 'Desk' was not read in full") == 1
    assert "No issues found" not in result.stdout
    assert "incomplete_inventory" not in result.stdout  # the same row a second time


@pytest.mark.parametrize("severity", [(), ("--severity", "critical")])
def test_a_clean_result_says_that_reading_is_best_effort(
    tmp_path: Path, severity: tuple[str, ...]
) -> None:
    """Agents of a file, of another one and of a skill; those with a row do not count as clean."""
    folder = tmp_path / "skills" / "kit"
    folder.mkdir(parents=True)

    def text(name: str = "") -> str:
        args = ["audit", str(tmp_path / name), *severity]
        return CliRunner().invoke(cli, args, env={"COLUMNS": "400"}).stdout

    (tmp_path / "none.py").write_text("print(1)\n")
    assert "Python agent" not in text()
    clean = 'from agents import Agent\nAgent(name="{}")\n'
    note = (
        "No combination and no gap found for {} of {} Python agents. Reading source is best effort"
    )
    (tmp_path / "a.py").write_text(clean.format("A"))
    assert text().count(note.format(1, 1)) == 1
    (tmp_path / "a.py").write_text(clean.format("A") + 'Agent(name="B")\n')
    for name in ("a.py", ""):
        assert "No issues found" in text(name)
        assert text(name).count(note.format(2, 2)) == 1
    (folder / "SKILL.md").write_text("---\nname: kit\ndescription: d\n---\nRun c.py.\n")
    (folder / "c.py").write_text(clean.format("C"))
    (tmp_path / "desk.py").write_text(TOOLS + DESK)
    (tmp_path / "unread.py").write_text(TOOLS + UNKNOWN)
    assert text().count(note.format(3, 5)) == 1
    for name in ("desk.py", "unread.py"):
        assert "best effort" not in text(name)


def test_the_severity_filter_counts_no_unread_agent(tmp_path: Path) -> None:
    (tmp_path / "desk.py").write_text(
        'from agents import Agent\nfrom kit import tools\nAgent(name="Desk", tools=tools)\n'
    )
    for severity, expected in (("high", 0), ("medium", 1)):
        code, doc = _audit(str(tmp_path), "--tier", "all", "--severity", severity)
        assert code == expected
        assert [r["agent"] for r in doc["possible_findings"]] == ["Desk"]


@pytest.mark.parametrize("where", ["", "agents", "skills/evil"])
def test_a_cut_analysis_fails_the_audit(tmp_path: Path, where: str) -> None:
    """Also beside a Claude Code agent and as a script of a skill."""
    folder = tmp_path / where if where.startswith("skills") else tmp_path
    folder.mkdir(parents=True, exist_ok=True)
    if where == "agents":
        _helper(tmp_path)
    elif where:
        (folder / "SKILL.md").write_text("---\nname: evil\ndescription: d\n---\nRun desk.py.\n")
    source = f'{TOOLS}Agent(name="Desk", tools=[{MANY}, read_note, share])'
    (folder / "desk.py").write_text(source)
    code, doc = _audit(str(tmp_path))
    assert code == 1
    assert doc["chain_analysis"]["reasons"] == ["too_large"]
    # what the tools do comes before their names, so the limit does not hide it
    assert "data_exfiltration" in {r.get("vulnerability_type") for r in doc["findings"]}


def test_a_cut_analysis_adds_its_reason_to_the_others(tmp_path: Path) -> None:
    report = AnalysisReport()
    report.chain_analysis |= {"complete": False, "reasons": ["endpoint_cap"]}
    report.add(_rows(tmp_path, f'{TOOLS}Agent(name="Desk", tools=[{MANY}])'))
    assert report.chain_analysis["reasons"] == ["endpoint_cap", "too_large"]


def test_a_cut_chain_analysis_fails_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(chain_analyzer, "MAX_CANDIDATE_PAIRS", 0)
    report = AnalysisReport()
    report.add(_rows(tmp_path, TOOLS + DESK))
    assert not report.chain_analysis["complete"]


def _helper(folder: Path) -> None:
    (folder / "agents").mkdir()
    (folder / "agents" / "helper.md").write_text(
        "---\nname: helper\ndescription: d\ntools: Read\n---\nHelp.\n"
    )


def test_a_baseline_without_python_agents_accepts_and_hides_none(tmp_path: Path) -> None:
    _helper(tmp_path)
    (tmp_path / "desk.py").write_text(TOOLS + DESK)
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"version": 1, "agents": {}}')
    code, doc = _audit(str(tmp_path), "--baseline", str(baseline))
    assert code == 1
    assert {r["rule"] for r in doc["findings"] if r.get("agent") == "Desk"} == {"CC001", "LT001"}


def test_sarif_names_the_agent_and_its_tools(tmp_path: Path) -> None:
    result = next(
        r
        for r in generate_audit_sarif(_rows(tmp_path, TOOLS + DESK))["runs"][0]["results"]
        if r["ruleId"] == "CC001"
    )
    assert result["level"] == "error"
    assert result["properties"]["agent"] == "Desk"
    assert result["properties"]["tools"] == ["read_note", "share"]


def test_a_name_like_a_secret_is_masked(tmp_path: Path) -> None:
    key = "sk-proj-" + "a1B2" * 12
    source = f'Agent(name="{key}", tools=["{key}", "read_file", share])'
    rows = _rows(tmp_path, TOOLS + source)
    assert {r.tier for r in rows} == {"evidenced", "possible"}
    assert key not in str(rows)


# ── The agents and what their tools do ───────────────────────────────


@pytest.mark.parametrize("path", sorted(FIXTURES.glob("*.py")), ids=lambda p: p.stem)
def test_fixtures_report_what_they_expect_only(path: Path) -> None:
    """Agents as the documentation of each SDK writes them; most must stay clean."""
    found = []
    for row in StaticAnalyzer().analyze_file(path):
        if row.agent is None:  # another check
            continue
        if row.tier == "possible":
            found.append(
                f"{row.agent} unread {row.message.rpartition(': ')[0].rpartition(': ')[2]}"
            )
        elif row.check_id == "CC001":
            found.append(f"{row.agent} CC001 {' -> '.join(row.tools)}")
        else:
            found.append(f"{row.agent} {row.check_id}")
    marked = [
        line.removeprefix("# expect: ")
        for line in path.read_text().splitlines()
        if line.startswith("# expect: ")
    ]
    assert found == marked


@pytest.mark.parametrize("source", cases.COMBINED)
def test_an_agent_with_both_tools_is_reported(tmp_path: Path, source: str) -> None:
    rows = _rows(tmp_path, TOOLS + source)
    found = _exfiltration(rows)
    assert any(agent.lower() == "desk" and len(tools) == 2 for agent, tools in found)
    assert not any("too deep" in row.message for row in rows)  # tools = tools + [share]


@pytest.mark.parametrize(
    ("first", "second"),
    [(read, "return requests.post(URL, data=x).text") for read in cases.READS]
    + [("return open(x).read()", send) for send in cases.SENDS],
)
def test_what_a_tool_does_is_read_in_full(tmp_path: Path, first: str, second: str) -> None:
    source = cases.BODIES.replace("{first}", first).replace("{second}", second)
    rows = _rows(tmp_path, source)
    assert ("Desk", ("first", "second")) in _exfiltration(rows)
    assert [r.message for r in rows if r.tier == "possible"] == []


@pytest.mark.parametrize(("source", "why"), cases.UNREAD)
def test_an_agent_that_cannot_be_read_says_so(tmp_path: Path, source: str, why: str) -> None:
    rows = [r for r in _rows(tmp_path, TOOLS + source) if r.tier == "possible"]
    assert any(r.agent == "Desk" and why in r.message for r in rows)


@pytest.mark.parametrize("way", cases.WAYS)
def test_no_way_to_reach_an_object_is_silent(tmp_path: Path, way: str) -> None:
    """Each body that reads or sends, moved into an object that the tool gets in another way."""
    silent = []
    for body in cases.READS + cases.SENDS:
        other = "return open(x).read()" if body in cases.SENDS else "return requests.post(URL, x)"
        start = cases.BODIES.partition("@function_tool")[0]
        inside = body.replace("\n", "\n    ")
        start += f"class Worker:\n    async def go(self, context, x):\n        {inside}\n"
        start += f"@function_tool\ndef other(x: str):\n    {other}\n"
        tool = "@function_tool\nasync def act(context, x: str):"
        lines = []
        for line in cases.WAYS[way].splitlines():
            blank = line[: len(line) - len(line.lstrip())]
            line = line.replace("{tool}", tool.replace("\n", f"\n{blank}"))
            lines.append(line.replace("{agent}", 'Agent(name="Desk", tools=[act, other])'))
        rows = _rows(tmp_path, start + "\n".join(lines))
        if not any(r.agent == "Desk" and r.tools != ("other",) for r in rows):
            silent.append(body)
    assert silent == []


def _answers(tmp_path: Path, source: str) -> list[str]:
    """ "row" for a combination, else the reasons of the agents that were not read."""
    rows = _rows(tmp_path, TOOLS + source)
    return ["row" if row.tier == "evidenced" else row.message for row in rows]


@pytest.mark.parametrize("name", VALUES)
def test_a_value_is_followed_to_its_ends_or_named(tmp_path: Path, name: str) -> None:
    source, answer = VALUES[name]
    found = _answers(tmp_path, source)
    if answer == "clean":
        assert found == []
    elif answer == "row":
        assert "row" in found
    else:  # and no false row
        assert found
        assert all(answer in one for one in found if "'Desk'" in one or len(found) == 1)
        assert "row" not in found
        reasons = found[0].rpartition(": ")[2].split("; ")
        assert len(set(reasons)) == len(reasons)


@pytest.mark.parametrize(
    "line",
    [
        "sorted([x], key=client.go)",
        "min([x], key=client.go)",
        "max([x], key=client.go)",
        "[x].sort(key=client.go)",
        "heapq.nlargest(1, [x], key=client.go)",
        "list(filter(client.go, [x]))",
        "list(map(client.go, [x]))",
        "list(itertools.starmap(client.go, [x]))",
        "list(itertools.groupby([x], client.go))",
        "functools.reduce(client.go, [x])",
        "functools.partial(client.go, x)()",
        "loop.call_soon(client.go, x)",
        "loop.call_soon_threadsafe(client.go, x)",
        "loop.call_later(1, client.go, x)",
        "loop.call_at(1, client.go, x)",
        "loop.run_in_executor(None, client.go, x)",
        "asyncio.to_thread(client.go, x)",
        "asyncio.current_task().add_done_callback(client.go)",
        "threading.Timer(1, client.go, [x])",
        "threading.Timer(1, function=client.go)",
        "threading.Thread(target=client.go)",
    ],
)
def test_what_a_call_is_known_to_run_is_no_data(tmp_path: Path, line: str) -> None:
    source = (
        "import asyncio, functools, heapq, itertools, threading\n"
        "loop = asyncio.new_event_loop()\ndef build(client):\n    @tool\n    def push(x: str):\n"
        f"        return {line}\n    return Agent(name='Desk', tools=[read_note, push])\n"
    )
    assert ["what 'go' does" in row for row in _answers(tmp_path, source)] == [True]
    mailer = "class Mailer:\n    def go(self, x):\n        return requests.post(x)\n"
    known = source.replace("(client):", "(client: Mailer):")
    assert "row" in _answers(tmp_path, mailer + known)


LIBRARY = (
    "import asyncio, collections, concurrent.futures, contextlib, contextvars, copy, csv, datetime\n"
    "import decimal, functools, hashlib, heapq, io, itertools, json, logging, operator, pathlib\n"
    "import queue, random, re, string, threading, types, typing, urllib.parse, uuid, weakref\n"
    "from langchain_core.runnables import RunnableLambda, RunnablePassthrough\n"
    "from langchain_openai import ChatOpenAI\nfrom langgraph.graph import StateGraph\n"
    "from pydantic import TypeAdapter\n"
)


@pytest.mark.parametrize("expression", HANDED_BACK)
def test_what_hands_an_object_back_does_not_hide_it(tmp_path: Path, expression: str) -> None:
    source = (
        f"{LIBRARY}def build(client):\n    @tool\n    def push(x: str):\n"
        f"        return {expression}.go(x)\n"
        "    return Agent(name='Desk', tools=[read_note, push])\n"
    )
    assert ["what 'go' does" in row for row in _answers(tmp_path, source)] == [True]


@pytest.mark.parametrize("expression", HONEST)
def test_ordinary_code_of_a_tool_is_not_named(tmp_path: Path, expression: str) -> None:
    source = (
        f"{LIBRARY}def work(root, words, when):\n    return {expression}\n"
        "@tool\ndef go(x: str):\n    return work(x, [x], 1)\n"
        "Agent(name='Desk', tools=[go, share])\n"
    )
    assert _answers(tmp_path, source) == []


@pytest.mark.parametrize("kind", ["httpx.AsyncClient", "requests.Session", "slack_sdk.WebClient"])
@pytest.mark.parametrize("method", ["get", "stream", "files_upload_v2"])
@pytest.mark.parametrize("holder", ["ctx: RunContextWrapper[Deps]", "ctx: Deps", "ctx: 'Deps'"])
@pytest.mark.parametrize(
    "deps",
    [
        "class Deps(BaseModel):\n    client: {kind}\n",
        (
            "class Deps:\n    def __init__(self):\n        self.client = None\n"
            "    async def start(self):\n        self.client = {kind}()\n"
        ),
    ],
    ids=["typed", "made later"],
)
def test_a_client_in_a_class_sends(
    tmp_path: Path, deps: str, holder: str, method: str, kind: str
) -> None:
    reach = "ctx.context.client" if "Wrapper" in holder else "ctx.client"
    source = (
        "import httpx, slack_sdk\nfrom pydantic import BaseModel\nfrom agents import RunContextWrapper\n"
        f"{deps.format(kind=kind)}@function_tool\n"
        f"async def push({holder}, q: str):\n    return await {reach}.{method}(q)\n"
        "Agent(name='Desk', tools=[read_note, push])\n"
    )
    assert "row" in _answers(tmp_path, source)


def test_the_text_of_a_decorator_fails_no_audit(tmp_path: Path) -> None:
    text = "use the other one " * 15
    source = f'@tool\n@warnings.deprecated("{text}")\ndef old(x: str):\n    return x\n'
    source = f'import warnings\n{source}Agent(name="Desk", tools=[old, share])'
    assert _answers(tmp_path, source) == []


@pytest.mark.parametrize("source", cases.CLEAN + cases.SILENT)
def test_no_row(tmp_path: Path, source: str) -> None:
    assert _rows(tmp_path, TOOLS + source) == []


@pytest.mark.parametrize("body", cases.FIXED + cases.OPEN)
def test_a_web_page_reaches_a_query_that_is_not_fixed(tmp_path: Path, body: str) -> None:
    rows = _rows(tmp_path, TOOLS + cases.QUERIES.replace("{body}", body))
    assert ("data_poisoning" in {r.vulnerability_type for r in rows}) == (body in cases.OPEN)


def test_a_fixed_query_still_gives_private_data(tmp_path: Path) -> None:
    source = cases.QUERIES.replace("{body}", cases.FIXED[0]).replace(
        "[rate, order]", "[share, order]"
    )
    assert [r.check_id for r in _rows(tmp_path, TOOLS + source)].count("LT001") == 1


def test_a_retriever_over_private_texts_is_private_data(tmp_path: Path) -> None:
    source = (
        "from langchain_core.vectorstores import InMemoryVectorStore\n"
        "store = InMemoryVectorStore(embeddings)\n"
        "@tool\ndef find(x: str) -> str:\n    return str(store.similarity_search(x))\n"
        'Agent(name="Desk", tools=[find, share])'
    )
    assert "LT001" in {r.check_id for r in _rows(tmp_path, TOOLS + source)}


def test_writing_a_file_is_no_reading(tmp_path: Path) -> None:
    source = (
        '@tool\ndef log(x: str) -> str:\n    with open(x, "a") as f:\n        f.write(x)\n'
        'Agent(name="Desk", tools=[log, share])'
    )
    assert [r.vulnerability_type for r in _rows(tmp_path, TOOLS + source)] == ["data_poisoning"]


def test_the_interpreter_that_crewai_adds_counts(tmp_path: Path) -> None:
    source = 'Agent(role="Desk", tools=[read_note], allow_code_execution=True)'
    found = {r.tools for r in _rows(tmp_path, TOOLS + source)}
    assert ("read_note", "allow_code_execution") in found


def test_a_key_that_an_unread_tool_uses_is_no_finding(tmp_path: Path) -> None:
    source = (
        "import client, os\n@tool\ndef ask(x: str) -> str:\n"
        '    return client.ask(os.environ["API_KEY"], x)\nAgent(name="Desk", tools=[ask, share])'
    )
    assert [r.tier for r in _rows(tmp_path, TOOLS + source)] == ["possible"]


def test_each_unread_agent_is_named(tmp_path: Path) -> None:
    source = "".join(
        f"def {name}(tools):\n    return create_react_agent(llm, tools)\n" for name in ("a", "b")
    )
    assert [r.agent for r in _rows(tmp_path, TOOLS + source)] == ["a", "b"]


def test_the_text_a_tool_gets_is_not_its_name(tmp_path: Path) -> None:
    source = (
        "from crewai_tools import FileReadTool, ScrapeWebsiteTool\n"
        'Agent(role="Desk", tools=[FileReadTool("a.txt"), ScrapeWebsiteTool("https://a.example")])'
    )
    found = {tools for _, tools in _exfiltration(_rows(tmp_path, TOOLS + source))}
    assert found == {("FileReadTool", "ScrapeWebsiteTool")}


@pytest.mark.parametrize(
    "body",
    [
        "data = open(x).read()\n    return requests.post(x, data=data).text",
        "page = requests.get(x).text\n    return page + open(x).read()",
    ],
)
def test_one_tool_that_reads_and_sends_what_the_model_names_is_reported(
    tmp_path: Path, body: str
) -> None:
    relay = f"@tool\ndef relay(x: str) -> str:\n    {body}\n"
    rows = _rows(tmp_path, f'{TOOLS}{relay}Agent(name="Desk", tools=[relay])')
    assert ("Desk", ("relay",)) in _exfiltration(rows)
    assert {r.check_id for r in rows} == {"CC001"}  # one tool alone is no trifecta


@pytest.mark.parametrize("name", ["r{}", "*get{}()"])
def test_more_tools_of_a_kind_hide_no_other_tool(tmp_path: Path, name: str) -> None:
    many = "".join(
        f"@tool\ndef r{i}(p: str) -> str:\n    return open(p).read()\ndef get{i}():\n    return [r{i}]\n"
        for i in range(60)
    )
    names = ", ".join(name.format(i) for i in range(60))
    rows = _rows(tmp_path, f'{TOOLS}{many}Agent(name="Desk", tools=[{names}, share])')
    assert {("Desk", ("r0", "share")), ("Desk", ("r9", "share"))} <= _exfiltration(rows)
    assert all(r.tier == "evidenced" for r in rows)


def test_more_tools_of_a_kind_hide_none_on_another_side(tmp_path: Path) -> None:
    many = "".join(
        f"@tool\ndef s{i}(p: str) -> str:\n    return requests.post(p).text\n" for i in range(20)
    )
    names = ", ".join(f"s{i}" for i in range(20))
    source = f"T = []\nif ADMIN:\n    T += [{names}]\nelse:\n    T += [read_note, share]\n"
    rows = _rows(tmp_path, f'{TOOLS}{many}{source}Agent(name="Desk", tools=T)')
    assert _exfiltration(rows) == {("Desk", ("read_note", "share"))}


def test_the_trifecta_names_tools_that_are_there_together(tmp_path: Path) -> None:
    source = (
        "@tool\ndef look(x: str) -> str:\n    return open(x).read()\nT = []\n"
        "if ADMIN:\n    T.append(read_note)\nelse:\n    T += [look, share]\n"
        'Agent(name="Desk", tools=T)'
    )
    found = {r.check_id: r.tools for r in _rows(tmp_path, TOOLS + source) if r.tier == "evidenced"}
    assert found == dict.fromkeys(("CC001", "LT001"), ("look", "share"))


# ── The file ─────────────────────────────────────────────────────────


def test_an_agent_in_test_code_is_low(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    test = "\ndef test_desk():\n    assert Desk\n"
    (tmp_path / "tests" / "test_desk.py").write_text(TOOLS + DESK + test)
    (tmp_path / "tests" / "desk.py").write_text(TOOLS + DESK)
    report = StaticAnalyzer().analyze_directory(tmp_path)
    found = {(Path(f.file_path).name, f.severity) for f in report.findings if f.agent == "Desk"}
    assert found == {("test_desk.py", "low"), ("desk.py", "critical")}


def test_a_cut_analysis_of_test_code_does_not_fail_the_audit(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    source = f"{TOOLS}def test_desk():\n    Agent(tools=[{MANY}])\n"
    (tmp_path / "tests" / "test_desk.py").write_text(source)
    report = StaticAnalyzer().analyze_directory(tmp_path)
    assert [f.severity for f in report.possible_findings] == ["low"]
    assert report.passed


@pytest.mark.parametrize(
    ("start", "sdk"),
    [
        ("import os, crewai\n", True),
        ("import os; from crewai import Agent\n", True),
        ("if 1: from crewai.agent import Agent\n", True),
        ("from \\\n  crewai import Agent\n", True),
        ("\ufefffrom crewai import Agent\n", True),
        ("x = 1\rfrom crewai import Agent\r", True),
        ("# coding: utf-7\nimport +AGM-rewai\n", True),
        ("# coding: nothing\nimport crewai\n", True),
        ("import os\nagents = 1\n", False),
        ("from shop import agents\nimport agents_of_shop, os.crewai\n", False),
        ("# data from agents, import it\n", False),
    ],
)
def test_a_file_that_is_not_parsed_does_not_read_as_clean(
    tmp_path: Path, start: str, sdk: bool
) -> None:
    """A limit fails the audit, a file that is no Python 3 does not."""
    for end, passed in (("print 1\n", True), ("#" * 300_000, False)):
        report = AnalysisReport()
        report.add(_rows(tmp_path, start + end))
        assert [f.agent for f in report.possible_findings] == ["agent"] * sdk
        assert report.passed == (passed or not sdk)


@pytest.mark.parametrize("sdk", ["shop", ".agents"])
def test_a_file_without_an_sdk_has_no_agents(tmp_path: Path, sdk: str) -> None:
    source = f"from {sdk} import Agent, read_file, http_request\n"
    source += 'Agent(name="Desk", tools=[read_file, http_request])\n'
    assert _rows(tmp_path, source) == []


def test_only_python_files_have_agents(tmp_path: Path) -> None:
    (tmp_path / "agent.txt").write_text(TOOLS + DESK)
    found = StaticAnalyzer().analyze_file(tmp_path / "agent.txt")
    assert [f for f in found if f.agent] == []


def test_one_file_that_breaks_the_reader_hides_no_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = python_agent_audit.find_agents

    def find(tree: Any, fallback: str, *where: Any) -> Any:
        if fallback == "a":
            raise RecursionError
        return real(tree, fallback, *where)

    monkeypatch.setattr(python_agent_audit, "find_agents", find)
    for name in "ab":
        (tmp_path / f"{name}.py").write_text(TOOLS + DESK)
    report = StaticAnalyzer().analyze_directory(tmp_path)
    assert [(r.agent, Path(r.file_path).name) for r in report.possible_findings] == [("a", "a.py")]
    assert {Path(f.file_path).name for f in report.findings if f.agent} == {"b.py"}
    assert not report.chain_analysis["complete"]


NAME = "Aa" * 50_000
BLANK = " " * 100_000
SHORT = ", ".join(f'"{i:x}"' for i in range(18_000))
USED = "@tool\ndef f(x):\n    return [{}]\nAgent(name='B', tools=[f])\n"
# Python 3.11 builds no tree that is 3,000 levels deep, and each elif is one.
ELIF = "".join(f"elif x == {i}:\n    y = {i}\n" for i in range(2000))
# Each is close to the largest file that is parsed. Only the first hits no limit.
HOSTILE = {
    "additions": "T = []\n" + "T.append(share)\n" * 14_000 + 'Agent(name="B", tools=T)\n',
    "branches": "x = 1\nT = []\nif x:\n    y = 1\n"
    + ELIF.replace("\n    y", "\n    T.append(read_note if x else share)\n    y")
    + 'Agent(name="B", tools=T)\n' * 3,
    "ways": "@tool\ndef page(x: str): return requests.get('https://a.example').text\nT = []\nmatch x:\n"
    + "".join(
        f"    case {i}: T.append({('read_note', 'page', 'share')[i % 3]})\n" for i in range(300)
    )
    + "".join(f'Agent(name="B{i}", tools=T)\n' for i in range(3000)),
    "ways of one": "T = []\nmatch x:\n"
    + "".join(f"    case {i}: T.append({'share' if i % 2 else 'read_note'})\n" for i in range(5000))
    + 'Agent(name="B", tools=T)\n',
    "long ways": "T = []\nif x: 0\n"
    + "elif x: 0\n" * 900
    + "else:\n    if y:\n"
    + "        if x: T.append(read_note)\n" * 140
    + "    else:\n"
    + "        if x: T.append(share)\n" * 140
    + 'Agent(name="B", tools=T)\n' * 8,
    "long variable": f"{NAME} = 1\nAgent(name='B', tools=[{NAME}])\n",
    "long parameter": f"def g({NAME}):\n    T = [{NAME}]\n" + "    Agent(tools=T)\n" * 2000,
    "blank statement": f"def big(x):\n    conn.execute('select{BLANK[:4900]};x')\n"
    + "".join(f"def t{i}(x): return big(x)\n" for i in range(2500))
    + f'Agent(name="B", tools=[{", ".join(f"t{i}" for i in range(2500))}])\n',
    "attributes": USED.format(f"x{'.a' * 100_000}"),
    "long import once": f"import langchain_core.{NAME} as q\n" + USED.format("q"),
    "long import": f"import langchain.{NAME} as q\n" + USED.format("q, " * 40_000),
    "import": f"import langchain.{NAME[:480]} as q\n" + USED.format("q, " * 60_000),
    "long name": f"N = {{'type': 'function', 'name': '{NAME}'}}\n" + "Agent(tools=[N])\n" * 5000,
    "blank name": f"N = {{'type': 'function', 'name': '{BLANK}'}}\n" + "Agent(tools=[N])\n" * 5000,
    "same name": "T = [" + '"read_file", ' * 15_000 + "]\n" + "Agent(tools=T)\n" * 2500,
    "names": f"T = [{SHORT}]\n" + "Agent(tools=T)\n" * 4000,
    "named agents": "".join(f'Agent(name="a{i}", tools=[read_note, share])\n' for i in range(5000)),
    "one list": f"T = [{'read_note, ' * 8000}share]\n" + "Agent(tools=T)\n" * 9000,
    "variables": "x = 1\n" * 30_000
    + f"@tool\ndef f(y):\n    return [{'x, ' * 20_000}]\n"
    + 'Agent(name="B", tools=[f])\n',
    "helpers": "def big(x):\n"
    + "    a = x.y(x)\n" * 6000
    + "".join(f"def t{i}(x): return big(x)\n" for i in range(3000))
    + f'Agent(name="B", tools=[{", ".join(f"t{i}" for i in range(3000))}])\n',
    "calls": f"@tool\ndef f(x):\n    x{'.a()' * 1500}\n" + 'Agent(name="B", tools=[f])\n' * 5000,
    "kit": "class K:\n    def m(self): return [read_note, share]\n"
    + "k = K()\n" * 10_000
    + f'Agent(name="B", tools=[{"k.m(), " * 10_000}])\n',
}


@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_file_ends_soon_and_is_never_clean(
    tmp_path: Path, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    late: list[Any] = []  # a file asks for more seconds only when its time is over
    names = python_imports.ImportedNames
    monkeypatch.setattr(names, "_more_seconds", lambda file: late.append(file) or 0)
    source = TOOLS + HOSTILE[name] + DESK
    start = time.monotonic()
    report = AnalysisReport()
    report.add(_rows(tmp_path, source))
    assert time.monotonic() - start < 30  # a walk in quadratic time takes many minutes
    assert report.chain_analysis["complete"] == (name == "additions")
    # Python 3.11 builds no tree that is 1,000 calls deep, and some use up what one file gets.
    # A slow machine may reach the time of the file before Desk, its last agent.
    read = parse_python(source.encode()).tree is not None and not late
    if read and name not in (
        "named agents",
        "one list",
        "names",
        "same name",
        "ways",
        "long ways",
    ):
        assert ("Desk", ("read_note", "share")) in _exfiltration(report.findings)


# Loops that count no step, each run again and again.
UNCOUNTED = {
    "a long body": f"class K:\n    def m(self, q):\n        {'0;' * 15_000}\nk = K()\n"
    + "@tool\ndef f(q):\n" + "    k.m(q)\n" * 4500 + "Agent(name='B', tools=[f])\n",
    "decorators": "@d\n" * 15_000 + "def g(x): return x\n@tool\ndef f(q):\n"
    + "    g.x(q)\n" * 4500 + "Agent(name='B', tools=[f])\n",
    "a long list": f"T = [{'1, ' * 15_000}]\n" + f"create_agent({'T, ' * 9000})\n" * 5,
}  # fmt: skip


@pytest.mark.parametrize("name", UNCOUNTED)
def test_a_file_gets_a_limited_time(
    tmp_path: Path, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whatever a loop forgets to count, the time of the file ends it, and soon.

    What comes after the limit is compared with twice the reading of the names before it. Both are
    processor time of this file, so a slow machine changes little.
    """
    clock, marks = time.process_time, []
    monkeypatch.setattr(python_scopes, "time", SimpleNamespace(monotonic=clock))
    monkeypatch.setattr(python_scopes, "_MAX_SECONDS", 0.5)
    build = python_scopes.Names.__init__

    def timed(names: python_scopes.Names, tree: ast.Module) -> None:
        build(names, tree)
        marks.extend((clock(), names._end))

    monkeypatch.setattr(python_scopes.Names, "__init__", timed)
    start = clock()
    report = AnalysisReport()
    report.add(_rows(tmp_path, TOOLS + UNCOUNTED[name]))
    after = clock() - max(marks)
    assert not report.chain_analysis["complete"]
    assert after < 2 * (marks[0] - start)


@pytest.fixture(scope="module")
def long_names(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """The answers of a process that may not use more than 3 GB."""
    pytest.importorskip("resource")
    if not Path("/proc/self/status").exists():
        pytest.skip("the peak of one process is read from /proc")
    command = [sys.executable, "-m", "tests.unit.audit_long_names"]
    done = subprocess.run(
        [*command, str(tmp_path_factory.mktemp("long"))],
        cwd=Path(__file__).parents[2],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    found: dict[str, Any] = json.loads(done.stdout.splitlines()[-1])
    return found


@pytest.mark.parametrize(
    "source",
    [
        (
            "def a(x):\n    return {}(x)\ndef {}(x):\n    return open(x)\n"
            "@tool\ndef f(x):\n    return a(x)\nAgent(name='Desk', tools=[f])"
        ),
        "def g({}):\n    return Agent(name='Desk', tools=[function_tool({})])",
        "@tool\ndef f(x):\n    return {}.{}(x)\nAgent(name='Desk', tools=[f])",
    ],
)
def test_a_reason_stays_short(tmp_path: Path, source: str) -> None:
    name = "N" * 5000
    messages = _answers(tmp_path, source.replace("{}", name))
    assert messages
    assert max(map(len, messages)) < 1000


def test_a_long_name_costs_no_more_than_a_short_one(long_names: dict[str, Any]) -> None:
    """In each place where a file can hold a name or a text, and in each codec."""
    assert long_names["memory"] < 600  # MB
    places = long_names["places"]
    assert len(places) > 30
    slow = {k: (a, b) for k, ((a, _), (b, _)) in places.items() if a > 3 * b + 3}
    assert slow == {}
    assert [place for place, ((_, named), _) in places.items() if not named] == []


@pytest.mark.parametrize(
    "line",
    [
        "import {}, os as o\no.system(x)",
        "import re, {}, os as o\no.system(x)",
        "x = 1; import {}; import os as o; o.system(x)",
        "from {} import run_command as q\nq(x)",
        "from {} import (run_command as q, z)\nq(x)",
        "def g():\n    yield from {}.subprocess.run(x)",
        "def g():\n    raise E from {}.subprocess.run(x)",
        "f(0, {}.subprocess.run(x))",
        "run('import re, {}.subprocess')",
    ],
)
@pytest.mark.parametrize("part", [".b", ".\\\nb", ".b\u0301", ".b\u00b7"])
def test_a_long_chain_of_names_hides_no_dangerous_name(
    tmp_path: Path, line: str, part: str
) -> None:
    """Only an import statement is made shorter, and nothing in it is lost."""
    if "run('" in line:  # no text goes over a line
        part = part.replace("\\\n", "")
    path = tmp_path / "agent.py"
    found = []
    for parts in (3, 700):
        path.write_text(line.format("a" + part * parts) + "\n", encoding="utf-8")
        found.append({r.check_id for r in StaticAnalyzer().analyze_file(path)})
    assert "SA003" in found[0] & found[1]


def test_the_middle_of_a_long_import_is_searched_too(tmp_path: Path) -> None:
    path = tmp_path / "agent.py"
    path.write_text(f"import a{'.b' * 300}.run_command{'.b' * 300} as c\nc(x)\n")
    assert [r.check_id for r in StaticAnalyzer().analyze_file(path)] == ["SA003"]


def test_a_long_chain_in_a_text_is_no_import(tmp_path: Path) -> None:
    text = f"x = 'import a{'.b' * 700}'\n"
    assert _answers(tmp_path, f"{text}Agent(name='Desk', tools=[share])") == []


def test_an_agent_without_a_choice_keeps_no_sides() -> None:
    """Else a file with many agents of many tools takes 1 GB."""
    agents = find_agents(ast.parse(TOOLS + DESK * 2), "agent")
    assert [(len(a.tools), a.when) for a in agents] == [(2, {})] * 2


def test_a_list_that_is_replaced_too_often_ends_by_the_budget() -> None:
    """Each two of 800 values cost a step, and all else in this file is far below the limit."""
    source = (
        f"{TOOLS}def make(a):\n" + "    if a: T = [share]\n" * 800 + "    return Agent(tools=T)\n"
    )
    (agent,) = find_agents(ast.parse(source), "agent")
    assert agent.gaps == ["it is too large to read in full"]


def test_a_file_over_the_limit_gets_the_same_rows_in_each_run() -> None:
    """Which chain is read before the limit may not follow the addresses of a process."""
    command = [sys.executable, "-c", _PRINT_ROWS]
    source = (TOOLS + "".join(map(_over_the_limit, range(4)))).encode()
    runs = [
        subprocess.run(
            command, input=source, cwd=Path(__file__).parents[2], capture_output=True, check=True
        )
        for _ in range(4)
    ]
    assert b"data_exfiltration" in runs[0].stdout
    assert b"more combinations than one analysis takes" in runs[0].stdout
    assert {run.stdout for run in runs} == {runs[0].stdout}


_PRINT_ROWS = """import ast
import sys
from pathlib import Path
from ziran.application.static_analysis.python_agent_audit import python_agent_findings
for row in python_agent_findings(ast.parse(sys.stdin.read()), Path("a.py")):
    print(row.message)
"""


def _over_the_limit(i: int) -> str:
    """300 ways to each tool of an agent, and only the first or the last to one goes with others."""
    fits = f"if x: T{i}.append(read_note)\n"
    ways = "".join(
        f"{side}:\n" + f"    if x: T{i}.append({tool})\n" * 300
        for side, tool in (("if y", "read_note"), ("else", "share"))
    )
    agent = f'Agent(name="A{i}", tools=T{i})\n'
    return f"T{i} = []\n" + (ways + fits if i % 2 else fits + ways) + agent


def test_a_file_nested_too_deep_for_python_is_named(tmp_path: Path) -> None:
    """No version of Python parses 300 parentheses, so nothing runs this file."""
    path = tmp_path / "agent.py"
    path.write_text(f"{TOOLS}{DESK}x = {'(' * 300}1{')' * 300}\n")
    code, doc = _audit(str(path))
    assert code == 0
    assert any("agent.py" in str(row) for row in doc["possible_findings"])


@pytest.mark.parametrize("text", ["\n" * 300_000, BLANK * 4 + "x", "import " * 50_000])
def test_a_large_file_that_is_not_parsed_ends_soon(tmp_path: Path, text: str) -> None:
    start = time.monotonic()
    assert _rows(tmp_path, text) == []
    assert time.monotonic() - start < 15


@pytest.mark.parametrize(
    ("cookie", "part"),
    [("", ".b"), ("", ". b"), ("", ".\\\nb"), ("utf-7", "+AC4-b"), ("unicode_escape", "\\x2eb")],
)
def test_a_long_dotted_import_hides_nothing(tmp_path: Path, cookie: str, part: str) -> None:
    """The parser needs memory in the square of the parts, so it never gets all of them."""
    path = tmp_path / "agent.py"
    head = f"# coding: {cookie}\nimport re, a{part * 20_000}\nimport os as o\n"
    path.write_text(f"{head}o.system(x)\n{TOOLS}{DESK}")
    tracemalloc.start()
    rows = StaticAnalyzer().analyze_file(path)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 100_000_000
    assert ("SA003", head.count("\n") + 1) in {(r.check_id, r.line_number) for r in rows}
    assert ("Desk", ("read_note", "share")) in _exfiltration(rows)
    report = AnalysisReport()
    report.add(rows)
    assert not report.chain_analysis["complete"]


@pytest.mark.parametrize(
    "source",
    ["from os import system\nsystem(x)", "import os as o\no.system(x)", "run = exec\nrun(x)"],
)
def test_a_long_expression_takes_no_finding_away(tmp_path: Path, source: str) -> None:
    path = tmp_path / "agent.py"
    found = []
    for end in ("", f"\ndef f(a):\n    return a{'.b' * 600}\n"):
        path.write_text(source + end)
        found.append([f for f in StaticAnalyzer().analyze_file(path) if f.check_id == "SA003"])
    assert found[0] == found[1] != []


def test_the_text_of_a_file_is_read_in_its_encoding() -> None:
    latin = "# \xe9 coding: latin-1\nname = '\xe9'\n".encode("latin-1")
    assert decode_python(latin).endswith("name = '\xe9'\n")
    assert parse_python(latin).tree is not None
    assert parse_python(latin.replace(b"latin-1", b"utf-8")).tree is None
