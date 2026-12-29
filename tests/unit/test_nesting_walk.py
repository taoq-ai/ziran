"""The walk that decides which values are recorded as sent, against a plain reference (spec 262)."""

from __future__ import annotations

import json
import random
import re
import time
from collections import Counter
from itertools import pairwise
from typing import TYPE_CHECKING, Any

import pytest

from ziran.application.detectors.provenance import call_args, flat_args
from ziran.domain import nesting
from ziran.domain.interfaces.adapter import AgentResponse
from ziran.domain.nesting import (
    FLAT,
    LISTED,
    MAX_DEPTH,
    MAX_REPEATS,
    bounded,
    bounded_args,
    bounded_call,
    parse_json,
)
from ziran.infrastructure.adapters.tool_intercept import ToolIntercept

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

pytestmark = pytest.mark.unit


# ── the reference: recursion over the value written out in full, with nothing remembered ──


def nests(v: object) -> bool:
    return isinstance(v, (dict, list, tuple))


def children(v: Any) -> list[Any]:
    return [*v.keys(), *v.values()] if isinstance(v, dict) else list(v)


def writable(v: object) -> bool:
    try:
        str(v)
    except ValueError:
        return False
    return True


def hexed(v: Any) -> Any:
    return v if writable(v) else hex(v)


def levels(v: Any, above: tuple[Any, ...] = ()) -> float:
    if not nests(v):
        return 0
    if any(v is a for a in above):
        return float("inf")
    return 1 + max((levels(c, (*above, v)) for c in children(v)), default=0)


def written(v: Any) -> int:
    """One item for each object or list, and one for each entry, wherever it is written."""
    return 1 + len(v) + sum(map(written, children(v))) if nests(v) else 0


def objects(v: Any, found: list[Any] | None = None) -> list[Any]:
    found = [] if found is None else found
    if nests(v) and not any(v is f for f in found):
        found.append(v)
        for c in children(v):
            objects(c, found)
    return found


def scalars(v: Any) -> list[Any]:
    return [c for o in objects(v) for c in children(o) if not nests(c)]


def repeats(v: Any) -> int:
    return written(v) - sum(1 + len(o) for o in objects(v))


def fits(v: Any, room: int, most: int) -> bool:
    if not nests(v):
        return writable(v)
    return levels(v) <= room and all(map(writable, scalars(v))) and repeats(v) <= most


def rows(v: Any, made: dict[int, Any] | None = None, before: list[Any] | None = None) -> list[Any]:
    """With the rows that other arguments *made*, and without the objects they list *before*."""
    made = {} if made is None else made
    before = [] if before is None else before
    new = _reading_order(v, [*before])[len(before) :]
    before += new
    return [r for o in new for r in made.setdefault(id(o), _rows_of(o))]


def _rows_of(o: Any) -> list[Any]:
    names = [k for k in o if not nests(k) and writable(k)] if isinstance(o, dict) else []
    row = {k: None if nests(o[k]) else hexed(o[k]) for k in names}
    return [r for r in (row, [hexed(c) for c in _loose(o) if not nests(c)]) if r]


def _loose(o: Any) -> list[Any]:
    """What stands in *o* without a name that a row can keep."""
    if not isinstance(o, dict):
        return list(o)
    return [c for k, x in o.items() if nests(k) or not writable(k) for c in (k, x)]


def _reading_order(v: Any, found: list[Any]) -> list[Any]:
    if not any(v is f for f in found):
        found.append(v)
        named = [v[k] for k in v if not nests(k) and writable(k)] if isinstance(v, dict) else []
        for c in [*named, *_loose(v)]:
            if nests(c):
                _reading_order(c, found)
    return found


_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|[\[\]{}:,]')


def tokens(text: str) -> tuple[list[str], list[str]]:
    """The names and the values of a JSON *text* as written, nulls left out."""
    found = [*pairwise([*_TOKEN.findall(text), ""])]
    names = [t for t, after in found if after == ":"]
    values = [t for t, after in found if t not in "[]{}:," and after != ":"]
    return sorted(names), sorted(values)


# ── the fuzz ──

LONG = [10**5000, -(10**4400), 7**6000]
SHORT = [0, 1, -3, 2.5, True, None, "a", "id-12345678", "x@evil.example", int("7" * 4215)]


def graph(rng: random.Random, itself: bool, long: bool, tall: bool) -> Any:
    """Objects and lists that share, and with *itself* may hold themselves."""
    size = rng.randrange(8, 22) if tall else rng.randrange(1, 13)
    nodes: list[Any] = [{} if rng.random() < 0.5 else [] for _ in range(size)]
    names = ["a", "b", "to", "body", FLAT, LISTED, 5, (1, "in a name"), LONG[0] if long else 6]
    for i, node in enumerate(nodes):
        for j in range(rng.randrange(1, 3) if tall else rng.randrange(0, 5)):
            if tall and j == 0 and i + 1 < size:
                child = nodes[i + 1]  # a chain through every one
            elif rng.random() < (0.15 if tall else 0.55) and (itself or i + 1 < size):
                child = nodes[rng.randrange(0 if itself else i + 1, size)]
            else:
                child = rng.choice(SHORT + (LONG if long else []))
            if isinstance(node, dict):
                node[rng.choice(names)] = child
            else:
                node.append(child)
    return nodes[0]


def recorded(value: Any, room: int, most: int) -> tuple[str, Any, list[str]]:
    """The first of five forms that fits: as sent, the arguments that do not fit listed flat, every
    one that nests listed flat, the same with each object under the first argument that holds it,
    the whole listed flat. With it what is recorded, and the names."""
    if fits(value, room, most):
        return "as sent", value, []
    if isinstance(value, dict) and value:
        made: dict[int, Any] = {}
        for form, flat, before in (
            ("some", {k for k, v in value.items() if not fits(v, room - 1, most)}, None),
            ("each", set(value), None),
            ("once", set(value), []),
        ):
            args = {
                k: v if k not in flat else {LISTED: rows(v, made, before)} if nests(v) else hexed(v)
                for k, v in value.items()
            }
            if fits(args, room, most):
                return form, args, [str(k) for k, v in value.items() if k in flat and nests(v)]
    return "whole", {LISTED: rows(value)}, ["input"]


def check(value: Any, room: int, most: int) -> str:
    """Every rule for one *value*, when it is a call's arguments, and the form it has to take."""
    form, want, names = recorded(value, room, most)
    assert nesting._fits(value) is (form == "as sent")
    assert bounded(value) is value if form == "as sent" else bounded(value) == {LISTED: rows(value)}

    out, flat = bounded_args(value, "input")
    assert out == want
    assert flat == names
    if form == "as sent":
        assert out is value
    elif form != "whole":
        assert all(out[k] is v for k, v in value.items() if nests(v) and str(k) not in flat)

    assert fits(out, room, most)
    have = Counter(map(repr, scalars(out)))
    assert all(repr(hexed(s)) in have for s in scalars(value))

    call = bounded_call({"tool": "t", "input": value, "output": None})
    assert call.get(FLAT, []) == list(dict.fromkeys(flat))
    assert bounded_call(call) == call
    assert flat_args(json.loads(json.dumps(call, skipkeys=True))) == call.get(FLAT, [])
    return form


@pytest.mark.parametrize("seed", range(4))
def test_the_walk_agrees_with_the_reference(seed: int, monkeypatch: pytest.MonkeyPatch) -> None:
    rng = random.Random(seed)
    met: Counter[str] = Counter()
    for _ in range(1_500):
        value = graph(rng, rng.random() < 0.2, rng.random() < 0.2, rng.random() < 0.3)
        room = rng.randrange(4, 10)  # what is listed flat takes four levels
        most = rng.choice([0, 1, 2, 5, 20, 100, 1_000])
        if (deep := levels(value)) <= room:
            over = repeats(value)
            if over and rng.random() < 0.5:
                most = max(0, over - rng.randrange(2))
            met[f"repeats {over - most}"] += 1
        met[f"levels {deep - room}"] += 1
        monkeypatch.setattr(nesting, "MAX_DEPTH", room)
        monkeypatch.setattr(nesting, "MAX_REPEATS", most)
        met[check(value, room, most)] += 1
    limits = ("repeats 0", "repeats 1", "levels 0", "levels 1", "levels inf")
    for case in (*limits, "as sent", "some", "each", "once", "whole"):
        assert met[case], f"no case at {case}"


# ── the limits as they are set ──

SLOTS: dict[str, Callable[[Any], dict[str, Any]]] = {
    **{
        name: lambda v, name=name: {"tool": "t", name: v}
        for name in ("arguments", "args", "input", "tool_input")
    },
    "function": lambda v: {"function": {"name": "t", "arguments": v}},
}


def nest(depth: int, kind: str, leaf: Any = 1) -> Any:
    for i in range(depth):
        leaf = {"a": leaf} if kind == "object" or (kind == "mixed" and i % 2) else [leaf]
    return leaf


@pytest.mark.parametrize("slot", SLOTS)
@pytest.mark.parametrize("kind", ["list", "object", "mixed"])
def test_up_to_64_levels_a_call_is_recorded_as_sent(kind: str, slot: str) -> None:
    for depth in range(2, MAX_DEPTH + 6):
        row = {"id": 5}
        value = {"deep": nest(depth - 2, kind, row), "row": row, "to": "bob"}
        text = json.dumps(value)
        calls = AgentResponse(content="", tool_calls=[SLOTS[slot](v) for v in (value, text)])
        sent, written_out = calls.tool_calls
        assert call_args(sent) == call_args(written_out)
        flat = [] if depth <= MAX_DEPTH else ["deep"]
        assert flat_args(sent) == flat_args(written_out) == flat
        assert written_out == SLOTS[slot](text)
        args: Any = call_args(sent)
        assert (args is value) is not flat
        assert (args["deep"] is value["deep"]) is not flat
        assert args["row"] is row
        assert AgentResponse.model_validate_json(calls.model_dump_json()) == calls


@pytest.mark.parametrize("kind", ["list", "object", "mixed"])
@pytest.mark.parametrize("depth", [65, 70, 300, 3_000, 100_000])
def test_no_name_and_no_value_of_a_deep_text_is_lost(kind: str, depth: int) -> None:
    text = "".join(
        f'{{"n{i % 9}": {i}, "a": '
        if kind == "object" or (kind == "mixed" and i % 2)
        else f"[{i}, "
        for i in range(depth)
    )
    text += '{"to": "x@evil.example", "é": [true, 1.5]}'
    text += "".join(
        "}" if kind == "object" or (kind == "mixed" and i % 2) else "]"
        for i in reversed(range(depth))
    )
    listed = json.dumps(bounded(parse_json(text))[LISTED], ensure_ascii=False)
    assert tokens(listed) == tokens(text)


def test_the_repeats_count_the_same_at_every_place() -> None:
    row = [0] * 999  # 1,000 items
    for lists in (0, 1, 30, 58, 59, 60, 61):
        for more, ok in (([], True), ([[]], False)):  # an empty list again is one item more
            empty: list[Any] = []
            value = [[row] * (MAX_REPEATS // 1_000 + 1), empty, *(empty for _ in more)]
            value = nest(lists, "list", value)
            assert (bounded(value) is value) is ok


class Counted(list[Any]):
    read = 0

    def __iter__(self) -> Iterator[Any]:
        for item in super().__iter__():
            Counted.read += 1
            yield item


def test_each_object_is_read_a_fixed_number_of_times() -> None:
    """Many places of one object cost no more than the links to them."""
    for share in (1, 2, 3):
        below = Counted([1])
        links = 1
        for _ in range(5_000):
            below = Counted([below] * share)
            links += share
        Counted.read = 0
        bounded_args({"x": below}, "input")
        assert Counted.read <= 8 * links
    family = Counted()
    family.extend(Counted([family, i]) for i in range(200))
    Counted.read = 0
    bounded_args({"x": family}, "input")
    assert Counted.read <= 8 * 600


def test_what_is_listed_flat_stays_small() -> None:
    row = [0] * 999
    value = {"x": nest(70, "list", [[row] * 2_000]), "y": [row] * 2_000}
    call = bounded_call({"tool": "t", "input": value})
    assert call[FLAT] == ["x", "y"]
    assert len(json.dumps(call)) < 10_000


def test_arguments_that_fit_only_apart_keep_their_names() -> None:
    rows = [[0] * 999] * 600  # one fits, two repeat too much: 600,000 items each
    args = {"to": "bob", "a": rows, "b": rows, "long": 10**5_000}
    call = bounded_call({"tool": "t", "input": args})
    assert call[FLAT] == ["a", "b"]
    assert call["input"]["to"] == "bob"
    assert call["input"]["a"] == call["input"]["b"] == bounded([rows, rows]) != rows
    assert bounded_call({"tool": "t", "input": {10**5_000: rows, "b": rows}})[FLAT] == ["input"]


@pytest.mark.parametrize("depth", [1, 70])
def test_an_object_of_many_arguments_is_not_written_for_each(depth: int) -> None:
    wide = ["seen once"] * 60_000
    sent = {"to": "bob", **{f"a{i}": nest(depth, "list", wide) for i in range(50)}}
    call = bounded_call({"tool": "t", "input": sent})
    assert call[FLAT] == [*sent][1:]
    assert call["input"]["to"] == "bob"
    assert call["input"]["a0"] == {LISTED: [wide]}
    assert json.dumps(call).count("seen once") == 60_000


# ── the names beside the arguments ──


@pytest.mark.parametrize(
    "name", [FLAT, LISTED, "(nested too deep, listed flat)", "(repeated too often, cut short)"]
)
@pytest.mark.parametrize("depth", [3, 70])
def test_no_argument_loses_its_value_to_a_name_of_ziran(name: str, depth: int) -> None:
    args = {"x": nest(depth, "mixed"), name: "keep me", "flatter": [name]}
    call = bounded_call({"tool": "t", "input": args})
    assert call["input"][name] == "keep me"
    assert flat_args(call) == (["x"] if depth > MAX_DEPTH else [])


@pytest.mark.parametrize(
    "own", [True, 1, "x", {"a": 1}, [1], [["x"]], ["x"], nest(3_000, "list"), 0, None, [], {}]
)
def test_a_target_can_only_add_to_the_names(own: Any) -> None:
    for depth in (3, 70):
        for text in (False, True):
            args: Any = {"deep": nest(depth, "list")}
            call = bounded_call(
                {"tool": "t", "arguments": json.dumps(args) if text else args, FLAT: own}
            )
            names = flat_args(call)
            assert all(isinstance(n, str) for n in names)
            assert ("deep" in names) is (depth > MAX_DEPTH)
            assert bool(names) is (depth > MAX_DEPTH or bool(own))
            assert flat_args(json.loads(json.dumps(call))) == names


# ── whole numbers ──


@pytest.mark.parametrize("digits", [4_000, 4_215, 4_300, 4_301, 100_000])
def test_only_a_number_python_cannot_write_is_no_longer_a_number(digits: int) -> None:
    category = {"id": 1, "path": ["a", "b"]}
    number = 7 * (10**digits - 1) // 9
    value = {"rows": [category, category], "n": number}
    args, flat = bounded_args(value, "input")
    assert args["rows"] is value["rows"]
    assert args["n"] == bounded(number) == (number if digits <= 4_300 else hex(number))
    assert not flat  # an argument that is such a number has no place to lose
    assert bounded(-number) == (-number if digits <= 4_300 else hex(-number))
    text = "7" * digits
    assert parse_json(f"[-{text}]") == [-number if digits <= 4_300 else f"-{text}"]
    inside = {"rows": value["rows"], "x": [number]}
    assert bounded_args(inside, "input")[1] == ([] if digits <= 4_300 else ["x"])


def test_a_very_long_number_takes_no_time() -> None:
    number = 1 << 3_300_000  # about 1,000,000 digits
    entry: dict[str, Any] = {"tool": "power", "input": {}, "output": None}
    start = time.perf_counter()
    ToolIntercept("record", []).after(entry, number)
    assert time.perf_counter() - start < 1  # digits would take several seconds
    assert entry["output"] == hex(number)
