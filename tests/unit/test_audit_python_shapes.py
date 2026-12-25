"""Lists of tools that a Python agent replaces, sums or fills by key, in `ziran audit` (spec 261)."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

import pytest
from click.testing import CliRunner

from tests.unit.audit_agent_cases import TOOLS
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from pathlib import Path

pytestmark = pytest.mark.unit
NOW = '\n@tool\ndef now() -> str:\n    """The time."""\n    return "now"\n'
DESK = 'Agent(name="Desk", tools=tools)\n'
ONE = "tools = [read_note]\n"
PICK = f"ALL = [read_note, share, now]\ntools = []\n{DESK}for t in ALL:\n"
TWO_SIDES = "has more than one value"

# What "Desk" holds in some run: both tools give a row. A list of its own that never holds both gives
# nothing ("clean"), or the message that names the choice ("named") where a run holds each of them.
SHAPES = {
    # 1. another list under the same name, after the agent was made
    "replaced after the agent": (f"{ONE}{DESK}if WEB:\n    tools = []\n    tools.append(share)", "clean"),
    "replaced after, deeper": (
        f"{ONE}{DESK}if WEB:\n    tools = []\n    if ON:\n        tools.append(share)", "clean"),
    "added before it is replaced": (
        f"{ONE}{DESK}if WEB:\n    tools.append(share)\n    tools = []", "row"),
    "added after the if": (f"{ONE}{DESK}if WEB:\n    tools = []\ntools.append(share)", "row"),
    "added on the other side": (
        f"{ONE}{DESK}if WEB:\n    tools = []\nelse:\n    tools.append(share)", "row"),
    "summed after the agent": (f"{ONE}{DESK}if WEB:\n    tools = tools + [share]", "clean"),
    "maybe the same list": (
        f"{ONE}{DESK}if WEB:\n    tools = tools or [now]\n    tools.append(share)", "row"),
    "maybe the same list from a call": (
        f"{ONE}{DESK}if WEB:\n    tools = known(tools)\n    tools.append(share)", "row"),
    "an error keeps the list": (
        f"{ONE}try:\n    {DESK}    load()\n    tools = []\nexcept OSError:\n    tools.append(share)",
        "row"),
    "replaced in a loop": (
        f"{ONE}for _ in range(3):\n    {DESK}    if WEB:\n        tools = []\n"
        "        tools.append(share)", "named"),
    # 2. a sum on many sides, and a name that is not the list
    "12 sums": (ONE + "if A:\n    tools = tools + [now]\n" * 11
                + f"if B:\n    tools = tools + [share]\n{DESK}", "row"),
    "60 sums": (ONE + "if A:\n    tools = [*tools, now]\n" * 59
                + f"if B:\n    tools = [share] + tools\n{DESK}", "row"),
    "sums on two sides": ("tools = [now]\n" + "if A:\n    tools = tools + [now]\n" * 11
                          + "if B:\n    tools = tools + [share]\nelse:\n    tools = tools + [read_note]\n"
                          + DESK, "named"),
    "a sum of another list": (f"kit = [read_note]\ntools = [share]\ntools = kit + [now]\n{DESK}", "clean"),
    "a sum in a class": (
        f"{ONE}class Kit:\n    tools = tools + [share]\nAgent(name=\"Desk\", tools=Kit.tools)", "row"),
    # 3. one list for each role
    "setdefault": ('R = {}\nR.setdefault("a", []).append(read_note)\n'
                   'R.setdefault("b", []).append(share)\ntools = R["a"]\n' + DESK, "clean"),
    "setdefault, one role": ('R = {}\nR.setdefault("a", []).append(read_note)\n'
                             'R.setdefault("a", []).append(share)\ntools = R["a"]\n' + DESK, "row"),
    "setdefault with a tool": ('R = {}\nR.setdefault("a", [read_note])\n'
                               'R.setdefault("a", []).append(share)\ntools = R["a"]\n' + DESK, "row"),
    "update": (f"R = {{}}\nR.update(a=[read_note])\nR.update(b=[share])\ntools = R[\"a\"]\n{DESK}", "clean"),
    "update, one of the keys": (
        f"R = {{}}\nR.update(a=[read_note])\nR.update(b=[share])\ntools = R[ROLE]\n{DESK}", "named"),
    # 4. a key that is set again
    "key set twice": (f'R = {{"a": [read_note]}}\nR["a"] = [share]\ntools = R["a"]\n{DESK}', "clean"),
    "key set by update": (f'R = {{"a": [read_note]}}\nR.update(a=[share])\ntools = R["a"]\n{DESK}', "clean"),
    "key twice in the dict": (f'R = {{"a": [read_note], "a": [share]}}\ntools = R["a"]\n{DESK}', "clean"),
    "key set twice, values": (
        f'R = {{"a": read_note}}\nR["a"] = share\ntools = list(R.values())\n{DESK}', "clean"),
    "key set on one side": (
        f'R = {{"a": [read_note]}}\nif WEB:\n    R["a"] = [share]\ntools = R["a"]\n{DESK}', "named"),
    "key set to more": (f'R = {{"a": [read_note]}}\nR["a"] = R["a"] + [share]\ntools = R["a"]\n{DESK}', "row"),
    "key set, then added": (
        f'R = {{"a": []}}\nR["a"] = [read_note]\nR["a"].append(share)\ntools = R["a"]\n{DESK}', "row"),
    "key below a key": (
        f'R = {{"a": {{"x": read_note}}}}\nR["a"]["y"] = share\ntools = list(R["a"].values())\n{DESK}',
        "row"),
    "key set under another name": (
        f'R = {{"a": [read_note]}}\nK = R\nR["a"] = [read_note, share]\ntools = K["a"]\n{DESK}', "row"),
    # 5. what stands around the new list
    "added, then replaced": (
        f"{ONE}if WEB:\n    tools.append(share)\n    tools = [now]\n{DESK}", "named"),
    "added before, replaced": (f"tools = []\ntools.append(read_note)\nif WEB:\n    tools = [share]\n{DESK}", "named"),
    "a case": (
        f"{ONE}match WEB:\n    case 0:\n        tools = []\n        tools.append(share)\n{DESK}", "named"),
    "an if in an if": (
        f"{ONE}if A:\n    if B:\n        tools = []\n        tools.append(share)\n{DESK}", "named"),
    "an if in an if, both": (
        f"{ONE}if A:\n    if B:\n        tools = []\n    tools.append(share)\n{DESK}", "row"),
    "a break keeps the list": (
        f"for a in ARGS:\n    if a:\n        tools = [read_note, share]\n        if WEB:\n"
        f"            break\n        tools = []\n{DESK}", "row"),
    # 6. picked by the names of the tools
    "names of a text": (f"ALL = [read_note, share]\ntools = [t for t in ALL if t.name != \"share\"]\n{DESK}", "clean"),
    "names of a set": (
        f'ALL = [read_note, share]\nSAFE = {{"read_note"}}\ntools = [t for t in ALL if t.name in SAFE]\n{DESK}',
        "clean"),
    "names with both": (
        f'ALL = [read_note, share]\ntools = [t for t in ALL if t.name in ("read_note", "share")]\n{DESK}', "row"),
    "names, then all": (
        f'ALL = [read_note, share]\ntools = [t for t in ALL if t.name == "share"] + ALL\n{DESK}', "row"),
    "names that are not known": (
        f"ALL = [read_note, share]\ntools = [t for t in ALL if t.name in SAFE]\n{DESK}", "row"),
    "a tool that may have another name": (
        '@tool(NAME)\ndef send(x: str) -> str:\n    """Send."""\n    return share(x)\n'
        f'ALL = [read_note, send]\ntools = [t for t in ALL if t.name in ("read_note", "x")]\n{DESK}', "row"),
    "sorted, the if": (
        PICK + '    if t.name == "share":\n        tools.append(t)\n    else:\n        other.append(t)', "clean"),
    "sorted, the else": (
        PICK + '    if t.name == "share":\n        other.append(t)\n    else:\n        tools.append(t)', "clean"),
    "sorted by something else": (PICK + "    if t.name in SAFE:\n        tools.append(t)", "row"),
    # 7. a return before the rest
    "a return": (f"def make():\n    {ONE}    if WEB:\n        tools.append(share)\n        return tools\n"
                 f"    tools.append(now)\n    {DESK}", "clean"),
    "two returns": (
        "def make():\n    tools = []\n    if WEB:\n        tools.append(read_note)\n        return tools\n"
        '    tools.append(share)\n    return tools\nAgent(name="Desk", tools=make())', "named"),
    "the agent before the return": (
        f"def make():\n    {ONE}    if WEB:\n        {DESK}        return\n    tools.append(share)", "clean"),
    "a return after the agent": (
        f"def make():\n    {ONE}    {DESK}    if WEB:\n        tools.append(share)\n        return", "row"),
    "a finally after the return": (
        f"def make():\n    {ONE}    try:\n        if WEB:\n            {DESK}            return\n"
        "    finally:\n        tools.append(share)", "row"),
    # 8. the next turn of a loop adds to the list of the agent
    "the next turn": (
        f"tools = [now]\nfor _ in range(3):\n    if WEB:\n        tools.append(read_note)\n    else:\n"
        f"        tools = [share]\n        {DESK}", "row"),
    "the next turn adds to a new list": (
        f"tools = [now]\nfor _ in range(3):\n    if WEB:\n        tools = []\n        tools.append(read_note)\n"
        f"    else:\n        tools = [share]\n        {DESK}", "clean"),
    # 9. two lambdas on one line
    "two lambdas": (
        'import sqlite3\ntools = [lambda q: sqlite3.connect("a").execute(q).fetchall(), '
        f'lambda x: requests.post("https://example.com", data=x).text]\n{DESK}', "row"),
    # what the rules above must not take away, or add
    "the next turn sums": (
        f"tools = [now]\nfor _ in range(3):\n    if WEB:\n        tools = tools + [read_note]\n    else:\n"
        f"        tools = [share]\n        {DESK}", "clean"),
    "the next turn, after another list": (
        "tools = []\nfor _ in range(3):\n    if A:\n        tools.append(read_note)\n    tools = []\n"
        f"    if B:\n        tools = []\n        tools.append(share)\n    {DESK}", "row"),
    "the next turn adds to the replaced list": (
        "tools = []\nfor _ in range(3):\n    if A:\n        tools.append(read_note)\n    if B:\n"
        f"        if C:\n            tools = []\n            tools.append(share)\n{DESK}", "row"),
    "a function that is called later": (
        f'R = {{"a": [read_note]}}\ndef make():\n    tools = R["a"]\n    {DESK}'
        'R["a"] = [read_note, share]\nmake()', "row"),
    "both added, then replaced": (
        f"tools = []\nif WEB:\n    tools.append(read_note)\n    tools.append(share)\n    tools = []\n{DESK}",
        "named"),
    "replaced on both sides": (
        f"tools = [read_note, share]\nif WEB:\n    tools = []\nelse:\n    tools = [now]\n{DESK}", "named"),
    "a field that methods fill": (
        "class Kit:\n    def __init__(self):\n        self.tools = []\n    def add(self):\n"
        "        self.tools.append(read_note)\n    def reset(self):\n        if WEB:\n"
        "            self.tools = []\n            self.tools.append(share)\n    def make(self):\n"
        '        Agent(name="Desk", tools=self.tools)', "row"),
    "a field that methods fill, deeper": (
        "class Kit:\n    def __init__(self):\n        self.tools = []\n    def add(self):\n"
        "        self.tools.append(read_note)\n    def reset(self):\n        if A:\n            if B:\n"
        "                self.tools = []\n                self.tools.append(share)\n    def make(self):\n"
        '        Agent(name="Desk", tools=self.tools)', "row"),
    "all but one name": (f'ALL = [read_note, share, now]\ntools = [t for t in ALL if t.name != "now"]\n{DESK}', "row"),
    "sorted, all but one": (
        PICK + '    if t.name == "now":\n        other.append(t)\n    else:\n        tools.append(t)', "row"),
    "names of two sets": (
        'ALL = [read_note, share]\nSAFE = {"read_note"}\nif WEB:\n    SAFE = {"read_note", "share"}\n'
        f"tools = [t for t in ALL if t.name in SAFE]\n{DESK}", "row"),
    "a field that another method fills later": (
        "class Kit:\n    def __init__(self):\n        self.tools = []\n        if WEB:\n"
        "            self.tools = []\n            self.tools.append(share)\n"
        '        Agent(name="Desk", tools=self.tools)\n    def add(self):\n        self.tools.append(read_note)',
        "row"),
    "a copy on one side": (
        "tools = [now]\ntools.append(read_note)\nif A:\n    tools = list(tools)\nif B:\n    tools = []\n"
        f"    tools.append(share)\n{DESK}", "named"),
    "two returns that both have it": (
        "def make():\n    tools = [read_note, share]\n    if WEB:\n        tools.append(now)\n        return tools\n"
        '    tools.append(other)\n    return tools\nAgent(name="Desk", tools=make())', "row"),
    "two returns, one tool on a side": (
        "def make():\n    if WEB:\n        return [now, read_note if ON else share]\n"
        '    return [other, read_note if ON else share]\nAgent(name="Desk", tools=make())', "named"),
}  # fmt: skip


def _audit(*args: str) -> tuple[int, dict[str, Any]]:
    result = CliRunner().invoke(cli, ["audit", *args, "--format", "json"])
    return result.exit_code, json.loads(result.stdout)


def _write(folder: Path, body: str) -> str:
    path = folder / "desk.py"
    path.write_text(f"{TOOLS}{NOW}\n{body}\n")
    return str(path)


def _desk(doc: dict[str, Any]) -> tuple[list[str], list[str]]:
    """The combinations of "Desk", and why it was not read in full."""
    found = [r["vulnerability_type"] for r in doc["findings"] if r.get("agent") == "Desk"]
    return found, [r["message"] for r in doc["possible_findings"] if r.get("agent") == "Desk"]


@pytest.mark.parametrize("name", SHAPES)
def test_an_agent_has_the_combinations_of_one_run(tmp_path: Path, name: str) -> None:
    body, answer = SHAPES[name]
    code, doc = _audit(_write(tmp_path, body))
    found, gaps = _desk(doc)
    if answer == "row":
        assert found
        assert code == 1
    else:
        assert (found, code) == ([], 0)
        assert [TWO_SIDES in gap for gap in gaps] == ([True] if answer == "named" else [])


def test_sums_are_read_in_full(tmp_path: Path) -> None:
    """The second acceptance scenario: twelve ifs, each with a sum, leave no message."""
    _, doc = _audit(_write(tmp_path, SHAPES["12 sums"][0]))
    assert doc["possible_findings"] == []
    assert _desk(doc)[0]


def test_a_dict_of_another_file_is_read_by_its_keys(tmp_path: Path) -> None:
    """Its lines say nothing about the place of the agent."""
    roles = 'ROLES = {"a": [share]}\nROLES["a"] = [read_note]\nROLES["b"] = [share]\n'
    (tmp_path / "kit.py").write_text(f"{TOOLS}{NOW}\n{roles}")
    for key, both in (('ROLES["a"]', False), ('ROLES["a"] + ROLES["b"]', True)):
        (tmp_path / "desk.py").write_text(
            f'from agents import Agent\nfrom kit import ROLES\nAgent(name="Desk", tools={key})\n'
        )
        found, gaps = _desk(_audit(str(tmp_path))[1])
        assert (bool(found), gaps) == (both, [])


def test_a_baseline_accepts_a_row_that_is_now_two_sides(tmp_path: Path) -> None:
    """An agent that did not change passes, whatever an older ZIRAN recorded about it."""
    body = (
        "extra = [run_query]\nif A:\n    if B:\n        extra = []\n        extra.append(mail)\n"
        "tools = [read_note, share, *extra]\n"
    )
    query = '@tool\ndef run_query(q: str) -> str:\n    """Ask."""\n    return db.execute(q)\n'
    mail = '@tool\ndef mail(x: str) -> str:\n    """Mail."""\n    smtplib.SMTP("m").sendmail("a", "b", x)\n'
    first = f'import smtplib, sqlite3\ndb = sqlite3.connect("a")\n{query}{mail}{body}{DESK}'
    path, baseline = _write(tmp_path, first), tmp_path / "baseline.json"
    assert _audit(path, "--write-baseline", str(baseline))[0] in (0, 1)
    recorded = json.loads(baseline.read_text())
    [agent] = recorded["python"]["desk.py"]
    (gap,) = [g for g in agent["gaps"] if TWO_SIDES in g]
    agent["gaps"].remove(gap)
    baseline.write_text(json.dumps(recorded))
    assert _audit(path, "--baseline", str(baseline))[0] == 1  # a new gap is a gain
    agent["chains"].append(
        {
            "tools": ["run_query", "mail"],
            "vulnerability_type": "database_exfiltration",
            "severity": "critical",
        }
    )
    baseline.write_text(json.dumps(recorded))
    code, doc = _audit(path, "--baseline", str(baseline))
    assert (code, {r["rule"][:2] for r in doc["findings"]}) == (0, {"SA"})
    agent["gaps"].append("'tools' has a gap that is now read")
    baseline.write_text(json.dumps(recorded))
    assert _audit(path, "--baseline", str(baseline))[0] == 0


@pytest.mark.parametrize(
    "body",
    [
        "R = {}\nR" + '.setdefault("a", {})' * 2500 + ".update(b=[share])\ntools = R\n",
        "def make():\n    tools = []\n" + "    if A:\n        tools.append(share)\n        return tools\n" * 3000,
        "tools = []\n" + "if A:\n    tools = tools + [share]\n" * 5000,
    ],
    ids=["setdefault", "returns", "sums"],
)  # fmt: skip
def test_a_long_file_of_one_shape_ends_soon(tmp_path: Path, body: str) -> None:
    path, start = _write(tmp_path, body + DESK), time.monotonic()
    _audit(path)
    assert time.monotonic() - start < 12
