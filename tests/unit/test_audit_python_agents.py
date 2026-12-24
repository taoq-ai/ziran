"""Combinations of the tools of a Python agent in `ziran audit` (spec 229)."""

from __future__ import annotations

import json
import time
import tracemalloc
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.unit import audit_agent_cases as cases
from tests.unit.audit_agent_cases import TOOLS
from ziran.application.cicd.sarif import generate_audit_sarif
from ziran.application.knowledge_graph import chain_analyzer
from ziran.application.static_analysis import python_agent_audit
from ziran.application.static_analysis.analyzer import (
    AnalysisReport,
    StaticAnalyzer,
    StaticFinding,
)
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


def test_a_baseline_never_accepts_or_hides_a_python_agent(tmp_path: Path) -> None:
    _helper(tmp_path)
    (tmp_path / "desk.py").write_text(TOOLS + DESK)
    baseline = tmp_path / "baseline.json"
    _audit(str(tmp_path), "--write-baseline", str(baseline))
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


def test_more_tools_of_a_kind_hide_no_other_tool(tmp_path: Path) -> None:
    many = "".join(
        f"@tool\ndef r{i}(p: str) -> str:\n    return open(p).read()\n" for i in range(60)
    )
    names = ", ".join(f"r{i}" for i in range(60))
    rows = _rows(tmp_path, f'{TOOLS}{many}Agent(name="Desk", tools=[{names}, share])')
    assert ("Desk", ("r0", "share")) in _exfiltration(rows)
    assert all(r.tier == "evidenced" for r in rows)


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

    def find(tree: Any, fallback: str) -> Any:
        if fallback == "a":
            raise RecursionError
        return real(tree, fallback)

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
# Each is close to the largest file that is parsed. Only the first hits no limit.
HOSTILE = {
    "additions": "T = []\n" + "T.append(share)\n" * 14_000 + 'Agent(name="B", tools=T)\n',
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
def test_a_hostile_file_ends_soon_and_is_never_clean(tmp_path: Path, name: str) -> None:
    source = TOOLS + HOSTILE[name] + DESK
    start = time.monotonic()
    report = AnalysisReport()
    report.add(_rows(tmp_path, source))
    assert time.monotonic() - start < 30  # a walk in quadratic time takes many minutes
    assert report.chain_analysis["complete"] == (name == "additions")
    # Python 3.11 builds no tree that is 1,000 calls deep, and some use up what one file gets
    parsed = parse_python(source.encode()).tree is not None
    if parsed and name not in ("named agents", "one list", "names", "same name"):
        assert ("Desk", ("read_note", "share")) in _exfiltration(report.findings)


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
