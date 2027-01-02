"""Read ``.ziran/answers.yaml`` (ADR 0011): plain data only, refused at its line otherwise.

An alias, a merge key or a tag is refused before anything is built, so nothing expands. Scalars
are read here, not by PyYAML's constructor: ``yes``, ``no``, dates and long numbers stay text,
which no fact allows.
"""

from __future__ import annotations

from pathlib import Path
from typing import NoReturn

import yaml
from pydantic import ValidationError

from ziran.application.calibration.inputs import InputError, read_operator_file
from ziran.domain.entities.answers import FACTS, Answers, allowed
from ziran.domain.text import printable

#: Where ``ziran audit`` reads the answers when ``--answers`` names no file.
DEFAULT_ANSWERS_PATH = Path(".ziran/answers.yaml")
_TAG = "tag:yaml.org,2002:"
_TAGGED = (yaml.ScalarEvent, yaml.MappingStartEvent, yaml.SequenceStartEvent)
# The contract needs 3 levels. PyYAML's scanner slows with each open level, so a deeper file is
# refused while it is read, not after.
_DEEPEST = 20


class AnswersError(ValueError):
    """A wrong answers file; the message names the file and the line, with controls escaped."""


def load_answers(path: Path) -> Answers:
    try:
        text = read_operator_file(path)
    except InputError as exc:  # it names the file
        raise AnswersError(printable(str(exc))) from None
    lines: dict[tuple[str, ...], int] = {}
    try:
        loader = yaml.SafeLoader(text)
    except yaml.reader.ReaderError as exc:
        _refuse(path, text.count("\n", 0, exc.position) + 1, "a control character")
    try:
        _events(path, loader)
        data = _data(path, yaml.compose(text, Loader=yaml.SafeLoader), (), lines)
    except AnswersError:
        raise
    except (yaml.YAMLError, ValueError, OverflowError) as exc:  # the scanner raises bare ones too
        mark = getattr(exc, "problem_mark", None)
        problem = (getattr(exc, "problem", None) or str(exc))[:100]
        _refuse(path, (mark.line if mark else loader.line) + 1, f"not plain YAML: {problem}")
    finally:
        loader.dispose()  # type: ignore[no-untyped-call]
    try:
        return Answers.model_validate(data)
    except ValidationError as exc:
        err = exc.errors(include_input=False, include_url=False)[0]
        loc = tuple(str(part) for part in err["loc"])
        line = next((lines[loc[:n]] for n in range(len(loc), 0, -1) if loc[:n] in lines), 1)
        _refuse(path, line, _what(loc, err["msg"]))


def _events(path: Path, loader: yaml.SafeLoader) -> None:
    """Refuse an alias, a tag, or nesting deeper than the contract needs, where it stands."""
    depth = 0
    while loader.check_event():  # type: ignore[no-untyped-call]
        event = loader.get_event()  # type: ignore[no-untyped-call]
        line = event.start_mark.line + 1
        if isinstance(event, yaml.AliasEvent):
            _refuse(path, line, "an alias is not allowed; write it out")
        if isinstance(event, _TAGGED) and event.tag is not None:
            _refuse(path, line, "a tag is not allowed")
        depth += isinstance(event, yaml.CollectionStartEvent)
        depth -= isinstance(event, yaml.CollectionEndEvent)
        if depth > _DEEPEST:
            _refuse(path, line, f"nested deeper than {_DEEPEST} levels")


def _refuse(path: Path, line: int, what: str) -> NoReturn:
    raise AnswersError(printable(f"{path}:{line}: {what}"))


def _data(
    path: Path, node: yaml.Node | None, at: tuple[str, ...], lines: dict[tuple[str, ...], int]
) -> object:
    """The value of *node*, with the line of each key; a key that stands twice is refused."""
    if isinstance(node, yaml.SequenceNode):
        return [_data(path, item, at, lines) for item in node.value]
    if not isinstance(node, yaml.MappingNode):
        return _scalar(node) if node else None
    data = {}
    seen: dict[str, int] = {}
    for key, value in node.value:
        line = key.start_mark.line + 1
        if key.tag == _TAG + "merge":
            _refuse(path, line, "a merge key (<<) is not allowed; write the keys out")
        if key.tag != _TAG + "str":  # 1, ~, true or a list
            _refuse(path, line, "a key must be text; put it in quotes")
        if key.value in seen:
            what = "a place" if at == ("places",) else "a key"
            _refuse(path, line, f"{what} stands twice (first at line {seen[key.value]})")
        seen[key.value] = lines[(*at, key.value)] = line
        data[key.value] = _data(path, value, (*at, key.value), lines)
    return data


def _scalar(node: yaml.Node) -> object:
    kind, text = node.tag.removeprefix(_TAG), str(node.value)
    if kind == "null":
        return None
    if kind == "bool" and text.lower() in ("true", "false"):
        return text.lower() == "true"
    if kind == "int" and text.isdigit() and len(text) < 10:  # the resolver matches ASCII only
        return int(text)
    return text


def _what(loc: tuple[str, ...], message: str) -> str:
    if loc[:1] != ("places",) or len(loc) < 2:
        return f"{loc[0][:100] if loc else 'the file'}: {message}"
    if len(loc) == 2:
        return "a place needs private or outsider_reads"
    if loc[2] in FACTS:
        return f"{loc[2]} must be {allowed(loc[2])}"
    if loc[2] == "[key]":
        return "a place name is one line of at most 500 characters, with no space at either end"
    return f"the facts are private ({allowed('private')}) and outsider_reads (true or false)"
