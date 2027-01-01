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


@pytest.mark.parametrize(
    ("text", "line", "says"),
    [
        (P + "  tool a: {private: maybe}\n", 3, "private must be true, false or own"),
        (P + "  tool a: {private: 1}\n", 3, "private must be true, false or own"),
        (P + "  tool a:\n    private:\n", 4, "private must be true, false or own"),
        (P + "  tool a:\n    outsider_reads: own\n", 4, "outsider_reads must be true or false"),
        (P + "  tool a: {outsider_writes: true}\n", 3, "private (true, false or own)"),
        (P + "  tool a: {}\n", 3, "a place needs private or outsider_reads"),
        (P + '  "tool a ": {private: true}\n', 3, "one line"),
        ("version: 2\nplaces: {}\n", 1, "version"),
        ("version: 1\nplaces: {}\ndeployment: {}\n", 3, "deployment"),
        ("", 1, "the file"),
        # what a parsed document cannot show
        (P + "  tool a: {private: true}\n  tool a: {private: false}\n", 4, "place stands twice"),
        (P + "  tool a: {private: true, private: false}\n", 3, "key stands twice"),
        (P + "  tool a: {private: !env SECRET}\n", 3, "tag"),
        (P + "  tool a: &f {private: true}\n  tool b: *f\n", 4, "alias"),
        (P + "  [\n", 4, "YAML"),
    ],
)
def test_a_wrong_file_is_refused_with_its_line(
    tmp_path: Path, text: str, line: int, says: str
) -> None:
    if not {"twice", "tag", "YAML", "alias"} & set(says.split()):
        assert list(VALID.iter_errors(yaml.safe_load(text)))  # the contract refuses it too
    path = _file(tmp_path, text)
    with pytest.raises(AnswersError) as caught:
        load_answers(path)
    assert str(caught.value).startswith(f"{path}:{line}: ")
    assert says in str(caught.value)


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
    agents = (
        'Agent(name="A", tools=[send0, read0, read1, read2, read3, read4])\n'
        'Agent(name="B", tools=[read0, send1, send2, send3, send4])\n'
    )
    _, doc, _ = _audit(tmp_path, TOOLS + tools + agents)
    counts = [q["findings"] for q in doc["questions"]]
    assert len(counts) == 10
    assert counts == sorted(counts, reverse=True)
    assert counts[0] > counts[-1]
    assert doc["questions"][0]["place"] == "tool read0"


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
