"""Read ``.ziran/answers.yaml`` (ADR 0011) with the safe loader: a tag such as ``!env`` is refused."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from ziran.application.calibration.inputs import InputError, read_operator_file
from ziran.domain.entities.answers import FACTS, Answers, allowed

#: Where ``ziran audit`` reads the answers when ``--answers`` names no file.
DEFAULT_ANSWERS_PATH = Path(".ziran/answers.yaml")


class AnswersError(ValueError):
    """A wrong answers file; the message names the file and the line, never a value."""


def load_answers(path: Path) -> Answers:
    try:
        text = read_operator_file(path)
    except InputError as exc:  # it names the file
        raise AnswersError(str(exc)) from None
    lines: dict[tuple[str, ...], int] = {}
    try:
        _lines(path, yaml.compose(text, Loader=yaml.SafeLoader), (), lines, set())
        data = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError) as exc:
        mark = getattr(exc, "problem_mark", None)
        problem = getattr(exc, "problem", None) or "too deep"
        line = mark.line + 1 if mark else 1
        raise AnswersError(f"{path}:{line}: not plain YAML: {problem}") from None
    try:
        return Answers.model_validate(data)
    except ValidationError as exc:
        err = exc.errors(include_input=False, include_url=False)[0]
        loc = tuple(str(part) for part in err["loc"])
        line = next((lines[loc[:n]] for n in range(len(loc), 0, -1) if loc[:n] in lines), 1)
        raise AnswersError(f"{path}:{line}: {_what(loc, err['msg'])}") from None


def _lines(
    path: Path,
    node: yaml.Node | None,
    at: tuple[str, ...],
    lines: dict[tuple[str, ...], int],
    read: set[int],
) -> None:
    """The line of each key under *node*; a key that stands twice is refused."""
    if not isinstance(node, yaml.MappingNode):
        return
    read.add(id(node))
    seen: dict[str, int] = {}
    for key, value in node.value:
        if not isinstance(key, yaml.ScalarNode):
            continue
        line = key.start_mark.line + 1
        if key.value in seen:
            what = "a place" if at == ("places",) else "a key"
            raise AnswersError(
                f"{path}:{line}: {what} stands twice (first at line {seen[key.value]})"
            )
        seen[key.value] = lines[(*at, key.value)] = line
        if id(value) in read:  # each use would be read, and refused, again
            raise AnswersError(f"{path}:{line}: an alias repeats a mapping; write it out")
        _lines(path, value, (*at, key.value), lines, read)


def _what(loc: tuple[str, ...], message: str) -> str:
    if loc[:1] != ("places",) or len(loc) < 2:
        return f"{loc[0] if loc else 'the file'}: {message}"
    if len(loc) == 2:
        return "a place needs private or outsider_reads"
    if loc[2] in FACTS:
        return f"{loc[2]} must be {allowed(loc[2])}"
    if loc[2] == "[key]":
        return "a place name is one line of at most 500 characters, with no space at either end"
    return f"the facts are private ({allowed('private')}) and outsider_reads (true or false)"
