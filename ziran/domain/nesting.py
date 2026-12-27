"""The limits on a value a target sends, set where a call is recorded (spec 262).

Python, its JSON reader and pydantic each stop at a depth of their own. A value every reader can
take is recorded as the object that was sent. Any other is listed flat as a whole, and the call
names it under :data:`FLAT`: such a call can prove a finding, and is never a pass.
"""

from __future__ import annotations

import json
import re
from itertools import chain
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

MAX_DEPTH = 64
#: Items a value may hold more often than once, counted as JSON writes them.
MAX_REPEATS = 1_000_000
#: The key of a recorded call that names what of it is listed flat.
FLAT = "flat"
#: What the rows of a flat value stand under, so that no path of a reader leads to a place in them.
#: It is for a person: no verdict depends on it.
LISTED = "(listed flat)"
_SIGN = re.compile(r"[ \t\n\r]*([\[\]{},:]?)")


def _nests(value: object) -> bool:
    return isinstance(value, (dict, list, tuple))


def _plain(value: Any) -> Any:
    """*value*, or its hex text when it is a whole number too long for Python to write."""
    if isinstance(value, int) and value.bit_length() > 2000:  # a shorter one can always be written
        try:
            int.__repr__(value)
        except ValueError:
            return hex(value)
    return value


def _fits(value: Any, above: int = 0) -> bool:
    """Whether every reader can take *value* as it is: at most MAX_DEPTH levels with the *above*
    that hold it, no whole number too long to write, and at most MAX_REPEATS items more when
    written out than it holds. Each object is read once. One inside itself has no last level."""
    if not _nests(value):
        return _plain(value) is value
    done: dict[int, tuple[int, int]] = {}  # the levels and the written items of each object read
    path: list[list[Any]] = []  # around the place being read: [what is left, levels, items, id]
    once = 0  # the items of every object, each counted one time
    node = value
    while True:
        if node is not None:
            if len(path) >= MAX_DEPTH - above:
                return False
            parts = chain(node, node.values()) if isinstance(node, dict) else iter(node)
            path.append([parts, 0, 1 + len(node), id(node)])
            once += 1 + len(node)
        frame, node = path[-1], None
        for item in frame[0]:
            if not _nests(item):
                if _plain(item) is not item:
                    return False
            elif (known := done.get(id(item))) is None:
                node = item
                break
            elif len(path) + known[0] > MAX_DEPTH - above:
                return False
            else:
                frame[1] = max(frame[1], known[0])
                frame[2] += known[1]
        if node is None:  # read to its end
            path.pop()
            levels, items = frame[1] + 1, frame[2]
            if not path:
                return bool(items - once <= MAX_REPEATS)
            done[frame[3]] = levels, items
            path[-1][1] = max(path[-1][1], levels)
            path[-1][2] += items


def _flat(
    value: Any,
    made: dict[int, tuple[list[Any], list[Any]]] | None = None,
    seen: set[int] | None = None,
    shown: Callable[[dict[Any, Any]], dict[Any, Any]] | None = None,
) -> Any:
    """*value* as rows: one for each object and list in it, in reading order, with its names and
    its values that do not nest. Each is listed once, wherever it stands and however deep.
    The arguments of a call share what they *made* of an object, its rows and what it holds, and
    leave out what they have *seen*. An object is listed as *shown* gives it."""
    if not _nests(value):
        return _plain(value)
    rows: list[Any] = []
    made = {} if made is None else made
    seen = set() if seen is None else seen
    todo = [value]
    while todo:
        node = todo.pop()
        place = id(node)
        if place in seen:
            continue
        seen.add(place)
        if place not in made:
            if shown and isinstance(node, dict):
                node = shown(node)
            named, rest = {}, node
            if isinstance(node, dict):
                # a name that changes as text could take another one's place: it stands beside its value
                named = {k: v for k, v in node.items() if not _nests(k) and _plain(k) is k}
                rest = [part for k, v in node.items() if k not in named for part in (k, v)]
            row = {k: None if _nests(v) else _plain(v) for k, v in named.items()}
            loose = [_plain(v) for v in rest if not _nests(v)]
            below = [v for v in chain(named.values(), rest) if _nests(v)]
            made[place] = [part for part in (row, loose) if part], below[::-1]
        rows += made[place][0]
        todo += made[place][1]
    return {LISTED: rows}


def bounded(value: Any) -> Any:
    """*value* itself, or listed flat when a reader could not take it. For a value that is written
    as text: only :func:`bounded_call` keeps the names of what it lists flat."""
    return value if _fits(value) else _flat(value)


def bounded_reply(
    value: Any, shown: Callable[[dict[Any, Any]], dict[Any, Any]] | None = None
) -> Any:
    """An answer that is an object, for the text of a reply. The limit is on each argument in it,
    so what holds them may have as many levels again. With *shown* it is listed flat, each object
    in it as that gives it."""
    return value if shown is None and _fits(value, -MAX_DEPTH) else _flat(value, shown=shown)


def bounded_args(value: Any, name: str) -> tuple[Any, list[str]]:
    """*value* as every reader can take it, and what of it is listed flat: its arguments by name,
    or *name* for the whole. An argument that fits stays the object it was, unless together they
    repeat too much: then each one that nests is listed flat. When the rows repeat too much as
    well, what several arguments hold is listed under the first of them."""
    if _fits(value) or not _nests(value):
        return _plain(value), []
    if isinstance(value, dict):
        fit = {i for i, v in {id(v): v for v in value.values()}.items() if _fits(v, 1)}
        made: dict[int, tuple[list[Any], list[Any]]] = {}
        for stay, seen in ((fit, None), ((), None), ((), set[int]())):
            kept = {k: v if id(v) in stay else _flat(v, made, seen) for k, v in value.items()}
            if _fits(kept):  # at the latest the third time, unless a name is no plain one
                return kept, [str(k) for k, v in value.items() if _nests(v) and kept[k] is not v]
    return _flat(value), [name]


def _names(call: dict[str, Any]) -> list[str]:
    """What *call* names under FLAT. A target may send anything there, which can only add a name."""
    own = call.get(FLAT)
    if isinstance(own, list) and all(isinstance(n, str) for n in own):
        return own
    return [FLAT] if own else []


def with_flat(call: dict[str, Any], sent: dict[str, Any]) -> dict[str, Any]:
    """*call*, which was built from chosen keys of *sent*, with the names that *sent* lists flat."""
    if names := _names(sent):
        call.setdefault(FLAT, []).extend(names)
    return call


def bounded_call(call: dict[str, Any]) -> dict[str, Any]:
    """*call* with each value as every reader can take it, and under FLAT the names listed flat.
    What holds the arguments does not count, and a call never loses a name it had."""
    flat = [*_names(call)]

    def fit(value: Any, name: Any) -> Any:
        kept, names = bounded_args(value, str(name))
        flat.extend(names)
        return kept

    out = {
        k: {n: fit(a, n) for n, a in v.items()}
        if k == "function" and isinstance(v, dict)
        else fit(v, k)
        for k, v in call.items()
        if k != FLAT
    }
    return out | ({FLAT: list(dict.fromkeys(flat))} if flat else {})


def parse_json(text: str | bytes) -> Any:
    """``json.loads`` at any depth, with a whole number too long for Python as its digits."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise
    except (RecursionError, ValueError):  # too deep, or too long a number
        pass
    if isinstance(text, bytes):
        text = text.decode(json.detect_encoding(text), "surrogatepass")
    return _parsed(text)


def _whole(digits: str) -> int | str:
    try:
        return int(digits)
    except ValueError:
        return digits


_decode = json.JSONDecoder(parse_int=_whole).raw_decode


def _parsed(text: str) -> Any:
    root: list[Any] = []
    stack: list[Any] = [root]
    name: str | None = None  # the name whose value comes next
    at, opened, ended = 0, False, False  # just past an opening bracket, or past a value
    while found := _SIGN.match(text, at):
        sign, at, node = found[1], found.end(), stack[-1]
        inside = isinstance(node, dict)
        if (opened or ended) and node is not root and sign == ("}" if inside else "]"):
            stack.pop()
            opened, ended = False, True
        elif ended:
            if node is root and at == len(text) and not sign:
                return root[0]
            if node is root or sign != ",":
                break
            ended = False
        elif inside and name is None:
            if sign or text[at : at + 1] != '"':
                break
            name, at = _decode(text, at)
            colon = _SIGN.match(text, at)
            if colon is None or colon[1] != ":":
                break
            at, opened = colon.end(), False
        elif sign and sign not in "[{":
            break
        else:
            value: Any = [] if sign == "[" else {}
            if not sign:
                value, at = _decode(text, at)
            if inside:
                node[name], name = value, None
            else:
                node.append(value)
            if sign:
                stack.append(value)
            opened, ended = bool(sign), not sign
    raise json.JSONDecodeError("Not one JSON value", text, at)
