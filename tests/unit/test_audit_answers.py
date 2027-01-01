"""The owner's questions and answers of `ziran audit` (ADR 0011, spec 271, ZIRAN-ASK-ANSWERS)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from tests.unit.audit_agent_cases import TOOLS
from tests.unit.test_answers_schema import VALID, printed
from ziran.domain.entities.answers import place_name
from ziran.infrastructure.config.answers import AnswersError, load_answers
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


# ── The file ─────────────────────────────────────────────────────────


def test_a_file_of_the_contract_loads(tmp_path: Path) -> None:
    text = (
        "version: 1\nplaces:\n  tool read_note: {private: own}\n"
        "  tool share:\n    outsider_reads: false\n"
    )
    assert list(VALID.iter_errors(yaml.safe_load(text))) == []
    answers = load_answers(_file(tmp_path, text))
    assert answers.places["tool read_note"].private == "own"
    assert answers.places["tool share"].outsider_reads is False


P = "version: 1\nplaces:\n"
CONTRACT_REFUSES = [
    (P + "  tool a: {private: maybe}\n", 3, "private must be true, false or own"),
    (P + "  tool a: {private: 1}\n", 3, "private must be true, false or own"),
    (P + "  tool a:\n    private:\n", 4, "private must be true, false or own"),
    (P + "  tool a:\n    outsider_reads: own\n", 4, "outsider_reads must be true or false"),
    (P + "  tool a: {outsider_reads: 1}\n", 3, "outsider_reads must be true or false"),
    (P + "  tool a: {outsider_writes: true}\n", 3, "private (true, false or own)"),
    (P + "  tool a: {}\n", 3, "a place needs private or outsider_reads"),
    (P + '  "tool a ": {private: true}\n', 3, "one line"),
    ("version: 2\nplaces: {}\n", 1, "version"),
    ("version: true\nplaces: {}\n", 1, "version"),
    ("version: 1\nplaces: {}\ndeployment: {}\n", 3, "deployment"),
    ('version: 1\nplaces: {}\n"x\\e]0;t\\a": 1\n', 3, "Extra inputs"),  # echoed escaped
    ("", 1, "the file"),
]
LOADER_REFUSES = [  # what the parsed document does not show, or what PyYAML reads otherwise
    (P + "  tool a: {private: true}\n  tool a: {private: false}\n", 4, "place stands twice"),
    (P + "  tool a: {private: true, private: false}\n", 3, "key stands twice"),
    (P + "  tool a: {private: !env SECRET}\n", 3, "tag"),
    (P + "  tool a: {private: !!bool maybe}\n", 3, "tag"),
    (P + "  tool a: {private: !!int abc}\n", 3, "tag"),
    (P + "  tool a: {private: yes}\n", 3, "private must be true, false or own"),
    (P + "  tool a: {outsider_reads: off}\n", 3, "outsider_reads must be true or false"),
    (P + "  tool a: {outsider_reads: 2027-13-01}\n", 3, "outsider_reads must be true or false"),
    (P + "  tool a: {private: " + "9" * 6000 + "}\n", 3, "private must be"),
    (P + "  tool a: &f {private: true}\n  tool b: *f\n", 4, "alias"),
    ("version: 1\nplaces: {}\njunk: [&a {k: 1}, {<<: [*a, *a]}]\n", 3, "alias"),
    (P + "  <<: {tool a: {private: true}}\n", 3, "merge"),
    (P + "  tool a: {<<: {private: true}}\n", 3, "merge"),
    (P + "  tool a: {private: true}\n  x\x1b: 1\n", 4, "control character"),
    (P + "  [\n", 4, "YAML"),
    # ECMA's "." of the contract refuses \r; Python's re, which jsonschema uses, does not
    (P + '  "tool a\\rb": {private: true}\n', 3, "one line"),
]


@pytest.mark.parametrize(
    ("text", "line", "says", "contract"),
    [(*case, True) for case in CONTRACT_REFUSES] + [(*case, False) for case in LOADER_REFUSES],
)
def test_a_wrong_file_is_refused_with_its_line(
    tmp_path: Path, text: str, line: int, says: str, contract: bool
) -> None:
    if contract:
        assert list(VALID.iter_errors(yaml.safe_load(text)))  # the contract refuses it too
    path = _file(tmp_path, text)
    with pytest.raises(AnswersError) as caught:
        load_answers(path)
    assert str(caught.value).startswith(f"{path}:{line}: ")
    assert says in str(caught.value)
    assert str(caught.value).isprintable()


def test_a_file_that_is_not_text_is_refused_by_name(tmp_path: Path) -> None:
    path = tmp_path / "answers.yaml"
    path.write_bytes(b"version: 1\nplaces: {\xff: {private: true}}\n")
    with pytest.raises(AnswersError, match="Not UTF-8"):
        load_answers(path)


def test_a_long_place_name_prints_within_the_contract_and_loads_back(tmp_path: Path) -> None:
    name = place_name("GET  https://example.org/\n" + "a" * 600)
    assert name == printed("GET https://example.org/ " + "a" * 600)
    assert len(name) == 500
    text = yaml.safe_dump({"version": 1, "places": {name: {"private": True}}}, width=10_000)
    assert list(load_answers(_file(tmp_path, text)).places) == [name]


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


def test_a_wrong_answer_stops_the_audit_before_any_report(tmp_path: Path) -> None:
    answers = _file(tmp_path, "version: 1\nplaces:\n  tool share: {outsider_reads: maybe}\n")
    sarif = tmp_path / "audit.sarif"
    code, doc, output = _audit(tmp_path, DESK, "--answers", str(answers), "--sarif", str(sarif))
    assert code not in (0, 1)
    assert doc == {}
    assert not sarif.exists()
    assert f"{answers}:3: outsider_reads must be true or false" in " ".join(output.split())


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
