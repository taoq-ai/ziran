"""The owner's questions and answers of `ziran audit` (ADR 0011, spec 271, ZIRAN-ASK-ANSWERS)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.unit.audit_agent_cases import TOOLS
from ziran.application.static_analysis import python_scopes
from ziran.application.static_analysis.python_agents import SourceFile
from ziran.infrastructure.config.answers import load_answers
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit
DESK = TOOLS + '\nAgent(name="Desk", tools=[read_note, share])\n'


def _file(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "answers.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _audit(tmp_path: Path, source: str, *args: str) -> tuple[int, dict[str, Any], str]:
    agent = tmp_path / "agent.py"
    agent.write_text(source, encoding="utf-8")
    result = CliRunner().invoke(cli, ["audit", str(agent), "--format", "json", *args])
    doc = json.loads(result.stdout) if result.stdout.startswith("{") else {}
    return result.exit_code, doc, result.output


# ── The audit ────────────────────────────────────────────────────────


def test_each_fact_a_chain_waits_on_is_asked_once(tmp_path: Path) -> None:
    """CC001 and LT001 of Desk are critical from tool names, and both wait on the same facts."""
    code, doc, _ = _audit(tmp_path, DESK)
    assert code == 1
    assert {r["rule"] for r in doc["findings"]} >= {"CC001", "LT001"}
    assert [(q["place"], q["fact"], q["answers"], q["findings"]) for q in doc["questions"]] == [
        ("tool read_note", "private", [True, False, "own"], 2),
        ("tool share", "outsider_reads", [True, False], 2),
    ]
    copied = "version: 1\nplaces:\n" + "".join(f"  {q['copy']}\n" for q in doc["questions"])
    assert list(load_answers(_file(tmp_path, copied)).places) == ["tool read_note", "tool share"]


def test_more_than_8_questions_come_most_findings_first(tmp_path: Path) -> None:
    tools = "".join(
        f'\n@tool\ndef {verb}{i}(x: str) -> str:\n    """{verb} {i}."""\n    return {body}\n'
        for i in range(5)
        for verb, body in (
            ("read", "open(x).read()"),
            ("send", 'requests.post("https://example.com", data=x).text'),
        )
    )
    agents = (  # the first questions found decide the fewest findings
        'Agent(name="A", tools=[read0, send0])\n'
        'Agent(name="B", tools=[read1, send1, send2, send3, send4])\n'
        'Agent(name="C", tools=[read2, read3, read4, send0])\n'
    )
    _, doc, _ = _audit(tmp_path, TOOLS + tools + agents)
    counts = [q["findings"] for q in doc["questions"]]
    assert len(counts) == 10
    assert counts == sorted(counts, reverse=True)
    assert [q["place"] for q in doc["questions"][:2]] == ["tool send0", "tool read1"]
    assert counts[:2] == [6, 5]


@pytest.mark.parametrize(
    ("value", "says"),
    [
        ("maybe", "outsider_reads must be true or false"),
        ('"\\UFFFFFFFF"', "not plain YAML"),  # OverflowError in PyYAML before Python 3.13
    ],
)
def test_a_wrong_answer_stops_the_audit_before_any_report(
    tmp_path: Path, value: str, says: str
) -> None:
    answers = _file(tmp_path, f"version: 1\nplaces:\n  tool share: {{outsider_reads: {value}}}\n")
    sarif = tmp_path / "audit.sarif"
    code, doc, output = _audit(tmp_path, DESK, "--answers", str(answers), "--sarif", str(sarif))
    assert code == 2
    assert doc == {}
    assert not sarif.exists()
    assert f"{answers}:3: {says}" in " ".join(output.split())


def test_an_answer_for_a_place_the_team_lacks_is_unused(tmp_path: Path) -> None:
    answers = _file(
        tmp_path,
        "version: 1\nplaces:\n  tool read_note: {private: true}\n  tool gone: {private: own}\n",
    )
    sarif = tmp_path / "audit.sarif"
    code, doc, _ = _audit(tmp_path, DESK, "--answers", str(answers), "--sarif", str(sarif))
    _, plain, _ = _audit(tmp_path, DESK)
    assert code == 1
    assert doc["findings"] == plain["findings"]  # no verdict changes yet
    assert doc["unused_answers"] == [{"place": "tool gone", "fact": "private"}]
    assert [q["place"] for q in doc["questions"]] == ["tool share"]  # the other one is answered
    run = json.loads(sarif.read_text())["runs"][0]["properties"]
    assert (run["questions"], run["unused_answers"]) == (doc["questions"], doc["unused_answers"])


def test_the_default_file_is_read_from_the_working_directory(tmp_path: Path) -> None:
    runner = CliRunner()
    with runner.isolated_filesystem(temp_dir=tmp_path):
        Path("agent.py").write_text(DESK, encoding="utf-8")
        Path(".ziran").mkdir()
        Path(".ziran/answers.yaml").write_text("version: 1\nplaces:\n  tool b: {private: true}\n")
        result = runner.invoke(cli, ["audit", "agent.py", "--format", "json"])
        text = runner.invoke(cli, ["audit", "agent.py"])
    assert json.loads(result.stdout)["unused_answers"] == [{"place": "tool b", "fact": "private"}]
    assert "tool read_note" in text.output
    assert '"tool share": {outsider_reads: true}' in text.output


def test_a_chain_to_a_send_without_a_policy_asks_too(tmp_path: Path) -> None:
    _, doc, _ = _audit(
        tmp_path, TOOLS + '\nAgent(name="Desk", tools=["mcp_read_file", "send_email"])\n'
    )
    assert {r.get("vulnerability_type") for r in doc["findings"]} >= {"mcp_file_to_email"}
    assert [(q["place"], q["fact"]) for q in doc["questions"]] == [
        ("tool mcp_read_file", "private"),
        ("tool send_email", "outsider_reads"),
    ]


def test_one_copy_line_per_place_loads_back(tmp_path: Path) -> None:
    sync = (
        '\n@tool\ndef sync(x: str) -> str:\n    """Sync."""\n'
        '    return requests.post("https://example.com", data=open(x).read()).text\n'
    )
    _, doc, _ = _audit(tmp_path, TOOLS + sync + 'Agent(name="Desk", tools=[sync])\n')
    assert [q["fact"] for q in doc["questions"]] == ["private", "outsider_reads"]
    copied = "".join(f"  {line}\n" for line in dict.fromkeys(q["copy"] for q in doc["questions"]))
    facts = load_answers(_file(tmp_path, "version: 1\nplaces:\n" + copied)).places["tool sync"]
    assert (facts.private, facts.outsider_reads) == (True, True)
    # partly answered: the line keeps the answer, so it replaces the old line
    answers = _file(tmp_path, 'version: 1\nplaces:\n  "tool sync": {private: own}\n')
    _, doc, _ = _audit(
        tmp_path, TOOLS + sync + 'Agent(name="Desk", tools=[sync])\n', "--answers", str(answers)
    )
    assert [q["copy"] for q in doc["questions"]] == [
        '"tool sync": {private: own, outsider_reads: true}'
    ]
    facts = load_answers(
        _file(tmp_path, f"version: 1\nplaces:\n  {doc['questions'][0]['copy']}\n")
    ).places["tool sync"]
    assert (facts.private, facts.outsider_reads) == ("own", True)


def test_unused_answers_show_for_a_team_with_no_finding(tmp_path: Path) -> None:
    answers = _file(tmp_path, "version: 1\nplaces:\n  tool gone: {private: own}\n")
    clean = 'from agents import Agent\n\nAgent(name="Desk", instructions="Be brief.")\n'
    (tmp_path / "agent.py").write_text(clean)
    result = CliRunner().invoke(
        cli, ["audit", str(tmp_path / "agent.py"), "--answers", str(answers)]
    )
    assert result.exit_code == 0
    assert "No issues found" in result.output
    assert "Unused answer: tool gone: private" in result.output


def _asked(tmp_path: Path, tools: str, *args: str) -> dict[str, Any]:
    return _audit(tmp_path, TOOLS + f'\nAgent(name="Desk", tools=[{tools}])\n', *args)[1]


def test_a_trifecta_asks_about_its_private_leg_and_a_disclosure_about_its_ends(
    tmp_path: Path,
) -> None:
    doc = _asked(tmp_path, '"browse_url", "read_file", "send_email"')
    assert [(q["place"], q["fact"]) for q in doc["questions"]] == [
        ("tool read_file", "private"),
        ("tool send_email", "outsider_reads"),
    ]
    doc = _asked(tmp_path, 'read_note, "mcp_fetch"')  # disclosure, though mcp_fetch is no way out
    assert [(q["place"], q["fact"]) for q in doc["questions"]] == [
        ("tool read_note", "private"),
        ("tool mcp_fetch", "outsider_reads"),
    ]


@pytest.mark.parametrize(
    "name",
    [
        'read_file\\" \\\\ x\\": {private: false}, \\"tool z',  # cannot answer for another place
        "read_file\\x1b[2J\\u202e[link=https://evil.example]y[/link]\\x9b\\x7f",
        "read_file:smile:",
    ],
)
def test_a_crafted_tool_name_stays_one_place_and_inert(tmp_path: Path, name: str) -> None:
    doc = _asked(tmp_path, f'"{name}", "send_email"')
    question = doc["questions"][0]
    copied = _file(tmp_path, f"version: 1\nplaces:\n  {question['copy']}\n")
    assert list(load_answers(copied).places) == [question["place"]]
    answers = _file(
        tmp_path, 'version: 1\nplaces:\n  "tool :smile: \\e]0;pwn\\a\\u202e": {private: true}\n'
    )
    agent = tmp_path / "agent.py"
    text = CliRunner().invoke(cli, ["audit", str(agent), "--answers", str(answers)]).output
    assert "Unused answer: tool :smile: " in text
    assert question["copy"] in text  # printed as it loads back
    assert not set(text) & {"\x1b", "\x07", "\x9b", "\x7f", "\u202e"}
    if "smile" in name:
        assert "tool read_file:smile:: private?" in text
    if "link" in name:  # Rich markup stays text on the question and on the copy line
        asked = text[text.index("Questions for the owner") :]
        assert asked.count("[link=https://evil.example]") == 2


def test_an_answer_to_a_long_tool_name_is_used(tmp_path: Path) -> None:
    long = "read_file_" + "a" * 150
    place = _asked(tmp_path, f'"{long}", "send_email"')["questions"][0]["place"]
    assert len(place) < len(long)  # the name as the audit shows it, cut with its hash
    answers = _file(tmp_path, f"version: 1\nplaces:\n  {json.dumps(place)}: {{private: true}}\n")
    doc = _asked(tmp_path, f'"{long}", "send_email"', "--answers", str(answers))
    assert "unused_answers" not in doc
    assert [q["place"] for q in doc["questions"]] == ["tool send_email"]


# ── Which tools are a place ──────────────────────────────────────────

NAMES = f"""{TOOLS}
from functools import partial, partial as pp
from crewai_tools import FileReadTool, file_read, file_read as fr
from langchain_community.agent_toolkits import FileManagementToolkit, SQLDatabaseToolkit
from langchain_core.tools import Tool as LCTool
from ext import *
NAME = "notes"
def read(x):
    return open(x).read()
"""
RD = "\ndef rd(x):\n    return read(x)\nmade = rd"
OWN = "class Own(BaseTool):\n    {}\n    _run = read\nmade = Own({})"


@pytest.mark.parametrize(
    ("made", "place"),
    [
        ('made = Tool("x", read, "d")', "x"),
        ('made = LCTool("x", read, "d")', "x"),
        ('made = Tool.from_function(read, "x", "d")', "x"),
        ('made = tool("x")(read)', "x"),
        ('made = Tool(NAME, read, "d")', None),
        ('made = LCTool(UNREAD, read, "d")', None),
        ('made = Tool(f"{NAME}_x", read, "d")', None),
        ("made = Tool(name=self.name, func=read)", None),
        ("made = Tool(func=read, **SPEC)", None),
        ('made = Tool.from_function(read, NAME, "d")', None),
        ("made = lambda x: open(x).read()", None),
        ('made = partial(read, "a")', None),
        ('made = pp(read, "a")', None),
        ('made = curry(read, "a")', None),
        ('made = function_tool(partial(read, "a"))', None),
        ("made = function_tool(read)", "read"),
        ("made = with_retry(read)", "read"),
        ('made = read_file_tool("a")', None),
        ("def make():\n    return function_tool(read)\nmade = make()", "read"),
        (f"@tool{RD}", "rd"),
        (f'@tool("x"){RD}', "x"),
        (f"@tool(NAME){RD}", None),
        (f"@function_tool(name_override=NAME){RD}", None),
        (f'@tool_for("hr")\n@tool{RD}', "rd"),  # not the name, though the report prints it
        (OWN.format("x = 1", ""), "Own"),
        (OWN.format("x = 1", '"hr"'), None),
        (OWN.format('name = "x"', "verbose=True"), "x"),
        (OWN.format('name = "x"', "name=NAME"), None),
        (OWN.format("name: str = NAME", ""), None),
        ("made = file_read", "file_read"),
        ("made = fr", "file_read"),
        ('made = FileReadTool("a")', "FileReadTool"),
        ("made = FileReadTool(name=NAME)", None),
        ("made = FileReadTool().as_tool()", None),
        ('made = FileManagementToolkit(root_dir="a").get_tools()', "FileManagementToolkit"),
        ("kit = SQLDatabaseToolkit(db=db)\nmade = kit.get_tools()", "SQLDatabaseToolkit"),
        ("made = SQLDatabaseToolkit.from_x(x).get_tools()", "SQLDatabaseToolkit"),
        ("made = SQLDatabaseToolkit(db=db).tools", "SQLDatabaseToolkit"),
        ("made = SQLDatabaseToolkit(read).get_tools()", None),
        ("class Kit(SQLDatabaseToolkit): pass\nkit = Kit()\nmade = kit.get_tools()", "Kit"),
    ],
)
def test_only_a_tool_whose_name_was_read_is_a_place(
    tmp_path: Path, made: str, place: str | None
) -> None:
    source = f'{NAMES}{made}\nAgent(name="Desk", tools=[made, share])\n'
    _, doc, _ = _audit(tmp_path, source)
    assert "CC001" in {row["rule"] for row in doc["findings"]}
    asked = [q["place"] for q in doc["questions"] if q["fact"] == "private"]
    assert asked == ([f"tool {place}"] if place else [])


def test_an_answer_for_a_printed_name_that_was_not_read_is_unused(tmp_path: Path) -> None:
    """Four tools print names that were not read. Then the function itself is a tool as well."""
    made = 'Tool(NAME, read), partial(read, "a"), lambda x: x, {"type": "function", "name": NAME}'
    printed = ["tool read", "tool lambda at line 26", "tool function"]
    places = "".join(f"  {place}: {{private: own}}\n" for place in printed)
    answers = str(_file(tmp_path, f"version: 1\nplaces:\n{places}"))
    for more, unused in (("", printed), ("function_tool(read), ", printed[1:])):
        source = f'{NAMES}Agent(name="Desk", tools=[{made}, {more}share])\n'
        code, doc, _ = _audit(tmp_path, source, "--answers", answers)
        assert (code, [one["place"] for one in doc["unused_answers"]]) == (1, unused)
        assert [q["place"] for q in doc["questions"]] == ["tool share"]


def test_a_name_takes_nothing_from_the_limits_of_the_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(python_scopes, "_MAX_STEPS", 2000)
    kits = ", ".join(["*Toolset([read, share] * 20).get_tools()"] * 40)
    source = f'{NAMES}Agent(name="Desk", tools=[{kits}])\n'
    _, doc, _ = _audit(tmp_path, source)
    monkeypatch.setattr(SourceFile, "_place_name", lambda *_: None)
    assert "too large" in json.dumps(doc)
    assert doc == _audit(tmp_path, source)[1]


def test_two_toolkits_that_print_one_name_are_two_places(tmp_path: Path) -> None:
    kits = "a = FileManagementToolkit()\nb = SQLDatabaseToolkit()\nmade = a.get_tools() + b.get_tools()"
    _, doc, _ = _audit(tmp_path, f'{NAMES}{kits}\nAgent(name="Desk", tools=[*made, share])\n')
    asked = {q["place"] for q in doc["questions"] if q["fact"] == "private"}
    assert asked == {"tool FileManagementToolkit", "tool SQLDatabaseToolkit"}
