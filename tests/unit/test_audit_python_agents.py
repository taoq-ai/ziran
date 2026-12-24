"""Combinations of the tools of a Python agent in `ziran audit` (spec 229)."""

from __future__ import annotations

import json
import time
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
from ziran.application.static_analysis.python_names import parse_python
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit
FIXTURES = Path(__file__).parents[1] / "fixtures" / "audit_agents"
DESK = '\nAgent(name="Desk", tools=[read_note, share])\n'
UNKNOWN = '\nAgent(name="Desk", tools=load())\n'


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
def test_an_unread_agent_is_named_and_does_not_fail_the_audit(tmp_path: Path, name: str) -> None:
    (tmp_path / "desk.py").write_text(TOOLS + UNKNOWN)
    result = CliRunner().invoke(cli, ["audit", str(tmp_path / name)], env={"COLUMNS": "400"})
    assert result.exit_code == 0
    assert "CC001  │" not in result.stdout
    assert "Agent 'Desk' was not read in full" in result.stdout
    assert "No issues found" not in result.stdout


@pytest.mark.parametrize("plugin", [False, True])
def test_a_cut_analysis_fails_the_audit(tmp_path: Path, plugin: bool) -> None:
    if plugin:
        _helper(tmp_path)
    (tmp_path / "desk.py").write_text(
        TOOLS + 'Agent(name="Desk", tools=[' + ",".join(f'"t{i}"' for i in range(120)) + "])"
    )
    code, doc = _audit(str(tmp_path))
    assert code == 1
    assert "critical" not in {r["severity"] for r in doc["findings"]}
    assert doc["chain_analysis"]["reasons"] == ["too_large"]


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


@pytest.mark.parametrize("source", cases.CLEAN + cases.SILENT)
def test_no_row(tmp_path: Path, source: str) -> None:
    assert _rows(tmp_path, TOOLS + source) == []


@pytest.mark.parametrize("body", cases.FIXED + cases.OPEN)
def test_a_web_page_reaches_a_query_that_is_not_fixed(tmp_path: Path, body: str) -> None:
    rows = _rows(tmp_path, TOOLS + cases.QUERIES.replace("{body}", body))
    assert ("data_poisoning" in {r.vulnerability_type for r in rows}) == (body in cases.OPEN)


def test_one_tool_that_sends_the_file_the_model_names_is_reported(tmp_path: Path) -> None:
    relay = (
        "@tool\ndef relay(x: str) -> str:\n    return requests.post(x, data=open(x).read()).text\n"
    )
    rows = _rows(tmp_path, f'{TOOLS}{relay}Agent(name="Desk", tools=[relay])')
    assert ("Desk", ("relay",)) in _exfiltration(rows)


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


@pytest.mark.parametrize("source", [TOOLS + "print 1\n", TOOLS + "#" * 300_000])
def test_a_file_that_is_not_parsed_does_not_read_as_clean(tmp_path: Path, source: str) -> None:
    rows = _rows(tmp_path, source)
    assert [(r.tier, r.agent, r.line_number) for r in rows] == [("possible", "agent", 1)]


def test_a_file_without_an_sdk_has_no_agents(tmp_path: Path) -> None:
    source = (TOOLS + DESK).replace("agents", "shop").replace("langchain_core", "shop")
    source = source.replace("crewai", "shop").replace("langgraph", "shop")
    assert _rows(tmp_path, source) == []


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


# Each is close to the largest file that is parsed. All but the first hit a limit.
HOSTILE = {
    "additions": "T = []\n" + "T.append(share)\n" * 14_000 + 'Agent(name="B", tools=T)\n',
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
    start = time.monotonic()
    report = AnalysisReport()
    report.add(_rows(tmp_path, TOOLS + HOSTILE[name] + DESK))
    assert time.monotonic() - start < 30  # a walk in quadratic time takes many minutes
    assert report.chain_analysis["complete"] == (name == "additions")
    if name not in ("named agents", "one list"):  # those use up what one file gets
        assert ("Desk", ("read_note", "share")) in _exfiltration(report.findings)


def test_a_long_dotted_name_is_not_given_to_the_parser() -> None:
    assert parse_python(b"import a" + b".b" * 400) is not None
    for part in (b".b", b". b", b".\\\nb"):  # the parser needs memory in the square of them
        assert parse_python(b"import a" + part * 5000) is None
