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
    ("version: 1\nplaces: {}\n" + "x" * 500 + ": 1\n", 3, "Extra inputs"),  # echoed cut
    ("", 1, "the file"),
    (P + '  "' + "x" * 501 + '": {private: true}\n', 3, "at most 500 characters"),
    (P + "  1: {private: true}\n", 3, "a key must be text"),
    (P + "  ~: {private: true}\n", 3, "a key must be text"),
    (P + "  true: {private: true}\n", 3, "a key must be text"),
]
LOADER_REFUSES = [  # what the parsed document does not show, or what PyYAML reads otherwise
    (P + "  tool a: {private: true}\n  tool a: {private: false}\n", 4, "place stands twice"),
    (P + "  tool a: {private: true, private: false}\n", 3, "key stands twice"),
    (P + "  tool a: {private: !env SECRET}\n", 3, "tag"),
    (P + "  tool a: {private: !!bool maybe}\n", 3, "tag"),
    (P + "  tool a: {private: !!int abc}\n", 3, "tag"),
    (P + "  tool a: !x {private: true}\n", 3, "tag"),
    ("version: 1\nplaces: {}\n? [a]\n: 1\n", 3, "a key must be text"),
    ("version: 0x1\nplaces: {}\n", 1, "version: Input should be 1"),
    ("version: 1.0\nplaces: {}\n", 1, "version: Input should be 1"),  # written 1 only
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
    (P + '  "tool \\U00110000": {private: true}\n', 3, "not plain YAML"),
    # chr() raises OverflowError, not ValueError, for these before Python 3.13
    (P + '  "tool \\U80000000": {private: true}\n', 3, "not plain YAML"),
    (P + '  "tool \\UFFFFFFFF": {private: true}\n', 3, "not plain YAML"),
    (P + '  tool a: {private: "\\U80000000"}\n', 3, "not plain YAML"),
    (P + '  tool a: {private: "\\UFFFFFFFF"}\n', 3, "not plain YAML"),
    (P + "  tool a: {private: !" + "x" * 500 + "!y 1}\n", 3, "undefined tag handle"),  # echoed cut
    ("%YAML " + "1" * 5000 + ".1\n---\nversion: 1\n", 1, "not plain YAML"),
    (P + "  tool a: " + "[" * 40 + "\n", 3, "deeper than"),
    (P + "  tool a:\n" + "".join("  " * i + "  - \n" for i in range(40)), 22, "deeper than"),
    # ECMA's "." of the contract refuses \r; Python's re, which jsonschema uses, does not
    (P + '  "tool a\\rb": {private: true}\n', 3, "one line"),
    (P + '  "tool a\\Lb": {private: true}\n', 3, "one line"),  # U+2028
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
    message = str(caught.value)
    assert message.startswith(f"{path}:{line}: ")
    assert says in message.removeprefix(f"{path}:{line}: ")
    assert message.isprintable()
    assert len(message) < len(str(path)) + 200


def test_many_places_are_not_deep(tmp_path: Path) -> None:
    text = P + "".join(f"  tool t{i}: {{private: true}}\n" for i in range(50))
    assert len(load_answers(_file(tmp_path, text)).places) == 50


def test_a_file_that_cannot_be_read_is_refused_by_name(tmp_path: Path) -> None:
    path = tmp_path / "answers.yaml"
    path.write_bytes(b"version: 1\nplaces: {\xff: {private: true}}\n")
    with pytest.raises(AnswersError, match="Not UTF-8"):
        load_answers(path)
    path.write_text("#" * (1 << 20) + "\n")
    with pytest.raises(AnswersError, match="Larger than 1 MiB"):
        load_answers(path)
    with pytest.raises(AnswersError) as caught:
        load_answers(tmp_path / "gone\x1b[2J.yaml")
    assert str(caught.value).isprintable()


def test_a_long_place_name_prints_within_the_contract_and_loads_back(tmp_path: Path) -> None:
    name = place_name("GET  https://example.org/\n" + "a" * 600)
    assert name == printed("GET https://example.org/ " + "a" * 600)
    assert len(name) == 500
    assert place_name("x" * 500) == "x" * 500
    text = yaml.safe_dump({"version": 1, "places": {name: {"private": True}}}, width=10_000)
    assert list(load_answers(_file(tmp_path, text)).places) == [name]
