"""When two keys of a dict of tools are one key, in `ziran audit` (spec 261).

Each program is run with a fake ``Agent``, so the answer of the audit is compared with what it holds.
Here each key stands beside those of its own class and beside ``BESIDE``, to take a few seconds.
"""

from __future__ import annotations

import ast
import itertools
import re
import textwrap
from pathlib import Path

import pytest

from tests.unit.audit_agent_cases import TOOLS
from ziran.application.static_analysis.python_agent_audit import python_agent_findings
from ziran.application.static_analysis.python_imports import Folder

pytestmark = pytest.mark.unit

SETUP = {
    "U": 'U = "u"\nV = "d"\nW = U',
    "Plain": 'class Plain:\n    USER = "u"\n    OTHER = "d"',
    "Alias": 'class Alias:\n    USER = "u"\n    DEFAULT = USER',
    "Twice": 'class Twice:\n    USER = "u"\n    DEFAULT = "u"',
    "Chain": 'class Chain:\n    USER = DEFAULT = "u"',
    "Pair": 'class Pair:\n    USER, OTHER = "ud"',
    "Under": 'class Under:\n    OTHER = "d"\n    if True:\n        USER = "u"',
    "After": 'class After:\n    USER = "u"\n    OTHER = "d"\nAfter.OTHER = "u"\nAfter.LATE = "u"',
    "Within": 'class Within:\n    USER = "d"\n    @classmethod\n    def set(cls):\n        cls.USER = "u"\nWithin.set()',
    "Base": 'class Base:\n    USER = "u"\nclass Child(Base):\n    OTHER = "d"\n    MORE = "u"',
    "Outer": 'class Outer:\n    class Inner:\n        USER = "u"\n        OTHER = "d"',
    "Made": 'class Made:\n    USER = str("u")\n    PAIR = ("u", 1)\n    SAME = ("u", 1)\n    LESS = -1',
    "Role": 'class Role(Enum):\n    USER = "u"\n    OTHER = "d"',
    "Level": 'class Level(Enum):\n    USER = "u"\n    OTHER = "d"',
    "Same": 'class Same(Enum):\n    USER = "u"\n    DEFAULT = USER\n    MORE = "u"\n    OTHER = "d"',
    "Auto": "class Auto(Enum):\n    USER = auto()\n    OTHER = auto()",
    "Mixed": "class Mixed(Enum):\n    USER = auto()\n    OTHER = 1",
    "Text": 'class Text(str, Enum):\n    USER = "u"\n    OTHER = "d"',
    "TextAuto": "class TextAuto(StrEnum):\n    U = auto()\n    D = auto()",
    "Number": "class Number(IntEnum):\n    ONE = 1\n    TWO = 2",
    "Empty": 'class Empty(Enum):\n    pass\nclass Kind(Empty):\n    USER = "u"\n    OTHER = "d"',
    "Init": 'class Init:\n    USER = "u"\n    OTHER = "d"\n    def __init__(self):\n        self.n = 1',
    "Either": 'if 0:\n    class Either:\n        USER = "d"\nelse:\n    class Either:\n        USER = "u"',
    "Call": 'class Call(Enum):\n    USER = str("u")\n    OTHER = str("u")',
    "Digit": "class Digit(str, Enum):\n    ONE = 1",
    "Tally": "class Tally(str, Enum):\n    U = auto()",
    "Own": 'class Own(Enum):\n    USER = 1\n    OTHER = 2\n    def __new__(cls, n):\n'
    '        one = object.__new__(cls)\n        one._value_ = "u"\n        return one',
}  # fmt: skip
KEYS = [
    '"u"', '"d"', "1", "-1", "U", "V", "W", "Plain.USER", "Plain.OTHER", "Alias.USER", "Alias.DEFAULT",
    "Twice.USER", "Twice.DEFAULT", "Chain.USER", "Chain.DEFAULT", "Pair.USER", "Pair.OTHER", "Under.USER",
    "Under.OTHER", "After.USER", "After.OTHER", "After.LATE", "Within.USER", "Base.USER", "Child.USER",
    "Child.OTHER", "Child.MORE", "Outer.Inner.USER", "Outer.Inner.OTHER", "Made.USER", "Made.PAIR",
    "Made.SAME", "Made.LESS", "Role.USER", "Role.OTHER", "Role.USER.value", "Level.USER", "Same.USER",
    "Same.DEFAULT", "Same.MORE", "Same.OTHER", "Auto.USER", "Auto.OTHER", "Mixed.USER", "Mixed.OTHER",
    "Text.USER", "Text.OTHER", "TextAuto.U", "TextAuto.D", "Number.ONE", "Number.TWO", "Kind.USER",
    "Kind.OTHER", "Own.USER", "Own.OTHER", "Init.USER", "Either.USER", "Call.USER", "Call.OTHER", "Digit.ONE",
    "Tally.U", '"1"',
]  # fmt: skip
BESIDE = ['"1"', '"u"', "U", "Plain.USER", "Role.USER", "Text.USER"]
WAYS = {
    "literal": "R = {%(a)s: [%(first)s], %(b)s: [%(second)s]}",
    "set": "R = {%(a)s: [%(first)s]}\nR[%(b)s] = [%(second)s]",
    "append": "R = {%(b)s: [], %(a)s: [%(first)s]}\nR[%(b)s].append(%(second)s)",
    "setdefault": "R = {}\nR.setdefault(%(a)s, []).append(%(first)s)\nR.setdefault(%(b)s, []).append(%(second)s)",
}  # fmt: skip
LISTS = [("read_note", "share"), ("read_note, share", "now"), ("now", "read_note, share")]
# what a class shows to be two keys: no message for these
APART = [
    ('"u"', '"d"'), ("Plain.USER", "Plain.OTHER"), ("Role.USER", "Role.OTHER"), ("Role.USER", "Level.USER"),
    ("Auto.USER", "Auto.OTHER"), ("Text.USER", "Text.OTHER"), ("TextAuto.U", "TextAuto.D"),
    ("Number.ONE", "Number.TWO"), ("Kind.USER", "Kind.OTHER"),
    ("Plain.USER", "Text.OTHER"), ("Auto.USER", "Role.USER"), ("Role.USER", '"u"'), ("Same.USER", "Same.OTHER"),
    ("Alias.USER", '"d"'), ("Init.USER", "Init.OTHER"), ("Plain", "Role"),
]  # fmt: skip


def program(a: str, b: str, way: str, lists: tuple[str, str]) -> str | None:
    """None when one ``append`` cannot take what the list needs."""
    first, second = lists
    if (way == "append" and "," in second) or (way == "setdefault" and "," in first + second):
        return None
    heads = "|".join(re.escape(key.split(".")[0]) for key in (a, b))
    needed = re.compile(rf"^( *class )?({heads})\b", re.MULTILINE)
    used = {name: text for name, text in SETUP.items() if needed.search(text)}
    filled = WAYS[way] % {"a": a, "b": b, "first": first, "second": second}
    return "\n".join([*used.values(), filled, f'Agent(name="Desk", tools=R[{a}])\n'])


def holds_both(source: str) -> bool:
    lists: list[list[str]] = []
    names = {name: name for name in ("read_note", "share", "now")}
    head = "from enum import Enum, IntEnum, StrEnum, auto\n"
    exec(head + source, {**names, "Agent": lambda name, tools: lists.append(tools)})
    return {"read_note", "share"} <= set(lists[0])


def answer(source: str, root: Path = Path()) -> str:
    head = f'{TOOLS}from enum import Enum, IntEnum, StrEnum, auto\n@tool\ndef now():\n    """Now."""\n    return 1\n'
    folder = Folder(root, ()) if root.name else None
    rows = python_agent_findings(ast.parse(head + source), root / "desk.py", folder=folder)
    if any("data_exfiltration" in row.message for row in rows):
        return "row"
    return "message" if rows else "quiet"


@pytest.mark.parametrize("a", KEYS)
def test_no_way_to_write_a_key_hides_an_agent(a: str) -> None:
    """An agent that holds both tools has a row or the message, for each pair of keys."""
    near = [b for b in KEYS if b.split(".")[0] == a.split(".")[0] or b in BESIDE]
    for b, way, lists in itertools.product(near, WAYS, LISTS):
        source = program(a, b, way, lists)
        if source and holds_both(source):
            assert answer(source) != "quiet", textwrap.indent(source, "  ")


@pytest.mark.parametrize(("a", "b"), APART)
@pytest.mark.parametrize("way", WAYS)
def test_keys_that_a_class_shows_to_differ_are_apart(a: str, b: str, way: str) -> None:
    for one, other in ((a, b), (b, a)):
        source = program(one, other, way, LISTS[0])
        assert source
        assert not holds_both(source)
        assert answer(source) == "quiet", source


@pytest.mark.parametrize("reach", ["import kit", "from kit import K", "from kit import K as kit"])
@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ('    USER = "u"\n    OTHER = "d"\n', "quiet"),
        ('    USER = "u"\n    OTHER = USER\n', "message"),
        ('    USER = "u"\n    OTHER = "u"\n', "row"),
        ('    USER = "u"\n    OTHER = "d"\nK.OTHER = "u"\n', "message"),
        ("    USER = OTHER = make()\n", "message"),
    ],
)
def test_the_keys_of_a_class_in_another_file(
    tmp_path: Path, reach: str, body: str, expected: str
) -> None:
    (tmp_path / "kit.py").write_text(f"class K:\n{body}")
    name = {"import kit": "kit.K", "from kit import K": "K"}.get(reach, "kit")
    source = (
        f"{reach}\nR = {{}}\nR.setdefault({name}.USER, []).append(read_note)\n"
        f'R.setdefault({name}.OTHER, []).append(share)\nAgent(name="Desk", tools=R[{name}.USER])\n'
    )
    assert answer(source, tmp_path) == expected
