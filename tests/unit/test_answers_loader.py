"""The owner's answers file, `.ziran/answers.yaml` (ADR 0011, spec 271, FR-001 to FR-003)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
import yaml

from tests.unit.test_answers_schema import VALID, printed
from ziran.domain.entities.answers import place_name
from ziran.infrastructure.config.answers import AnswersError, load_answers

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit


def _file(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "answers.yaml"
    path.write_text(text, encoding="utf-8")
    return path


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
