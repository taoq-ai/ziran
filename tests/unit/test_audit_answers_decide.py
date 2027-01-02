"""What the owner's answers decide in `ziran audit` (ADR 0011, spec 271, ZIRAN-ASK-DECIDE)."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.unit.audit_agent_cases import TOOLS
from tests.unit.test_audit_answers import _audit
from tests.unit.test_audit_cross_file import HUGE, small_limits
from ziran.application.static_analysis.analyzer import StaticAnalyzer
from ziran.application.static_analysis.python_agent_audit import decide
from ziran.infrastructure.config.answers import load_answers
from ziran.interfaces.cli.main import cli

__all__ = ["small_limits"]  # a fixture
pytestmark = pytest.mark.unit
TWINS = Path(__file__).parents[1] / "fixtures" / "audit_agents" / "answers_twins"
PAIR = '"search_users", "send_email"'  # pii_leakage, high from the names
NAMES = ("Desk", ":smile:", "[/x]")  # two that Rich would read as its own
FOUR = "read_note, read_log, share, post_log"
DESK = f"""{TOOLS}
import os, smtplib, sqlite3
read_log = Tool("read_log", lambda path: open(path).read(), "Read a log.")
post_log = Tool("post_log", lambda text: requests.post("https://example.com", data=text), "Post.")
"""
PINGS = ", ".join(f"ping{i}" for i in range(12))
for ping in PINGS.split(", "):
    DESK += f'''
@tool
def {ping}() -> str:
    """Ping."""
    return requests.post("https://example.com").text
'''
# an answer in the tables below: read_note=no
SAID: dict[str, tuple[str, bool | str]] = {
    "yes": ("private", True),
    "no": ("private", False),
    "own": ("private", "own"),
    "read": ("outsider_reads", True),
    "unread": ("outsider_reads", False),
}


def _answers(tmp_path: Path, said: str) -> str:
    places: dict[str, dict[str, bool | str]] = {}
    for name, word in (one.split("=") for one in said.split()):
        places.setdefault(f"tool {name}", {}).update([SAID[word]])
    path = tmp_path / "answers.yaml"
    path.write_text(json.dumps({"version": 1, "places": places}), encoding="utf-8")
    return str(path)


def _decided(tmp_path: Path, tools: str, said: str) -> dict[str, str]:
    """Each combination of an agent: its severity or ``removed``, and the answers that decided."""
    source = f'{DESK}\nAgent(name="Desk", tools=[{tools}])\n'
    if "huge" in tools:  # it takes more steps than one reading has
        (tmp_path / "helpers.py").write_text(HUGE, encoding="utf-8")
        source = f"from helpers import huge\n{source}"
    (tmp_path / "agent.py").write_text(source, encoding="utf-8")
    args = ["audit", str(tmp_path), "--format", "json", "--answers", _answers(tmp_path, said)]
    doc = json.loads(CliRunner().invoke(cli, args).stdout)
    words = {fact: word for word, fact in SAID.items()}
    found = {}
    for row in doc["findings"] + doc.get("removed_findings", []):
        if row["rule"] in ("CC001", "LT001"):
            kind = row["vulnerability_type"]
            name = kind if kind == "lethal_trifecta" else " ".join([kind, *row["tools"]])
            because = [
                f"{a['place'].removeprefix('tool ')}={words[a['fact'], a['answer']]}"
                for a in row["evidence"].get("answers", [])
            ]
            outcome = row["severity"] if row in doc["findings"] else "removed"
            found[name] = " ".join([outcome, *because])
    return found


@pytest.mark.parametrize(
    ("tools", "said", "finding", "outcome"),
    [
        # every pair of answers
        (PAIR, "", "pii_leakage", "high"),
        (PAIR, "search_users=yes", "pii_leakage", "high"),
        (PAIR, "send_email=read", "pii_leakage", "high"),
        (PAIR, "search_users=yes send_email=read", "pii_leakage", "critical *"),
        (PAIR, "search_users=no", "pii_leakage", "removed *"),
        (PAIR, "search_users=own", "pii_leakage", "removed *"),
        (PAIR, "send_email=unread", "pii_leakage", "removed *"),
        (PAIR, "search_users=no send_email=read", "pii_leakage", "removed search_users=no"),
        (PAIR, "search_users=own send_email=read", "pii_leakage", "removed search_users=own"),
        (PAIR, "search_users=yes send_email=unread", "pii_leakage", "removed send_email=unread"),
        (PAIR, "search_users=no send_email=unread", "pii_leakage", "removed *"),
        # every kind of leak, two of them without a policy in their evidence
        ("read_note, share", "read_note=no", "data_exfiltration", "removed *"),
        ("read_note, share", "read_note=no", "lethal_trifecta", "removed *"),
        ('"scrape", "send_email"', "scrape=no", "scraped_data_leak", "removed *"),
        ('"get_session", "http_request"', "get_session=no", "session_hijacking", "removed *"),
        ('"mcp_read_file", "send_email"', "mcp_read_file=no", "mcp_file_to_email", "removed *"),
        # the last tool can send, but the harm is not that someone reads what it sends
        ('"http_request", "send_update_memory"', "http_request=no", "memory_poisoning", "high"),
        ('"read_file", "send_execute_code"', "read_file=no", "file_to_rce", "critical"),
        ('"http_request", "send_update_memory"', "http_request=own send_update_memory=read", "memory_poisoning", "high"),
        ('"sign_transaction", "http_request"', "http_request=unread", "transaction_", "critical"),
        # a trifecta with two sources and two sends
        (FOUR, "read_note=no", "lethal_trifecta", "critical"),
        (FOUR, "share=unread", "lethal_trifecta", "critical"),
        (FOUR, "read_note=no share=unread", "lethal_trifecta", "critical"),
        (FOUR, "read_note=no read_log=own", "lethal_trifecta", "removed *"),
        (FOUR, "share=unread post_log=unread", "lethal_trifecta", "removed *"),
        (FOUR, "read_note=no read_log=yes share=unread post_log=read", "lethal_trifecta", "critical read_log=yes post_log=read"),
        # no run has both the private source and the send that an outsider reads
        ("read_log, post_log] + [*([read_note] if ON else [share])", "read_note=yes share=read", "lethal_trifecta", "critical"),
        # its name says nothing, the owner does
        (f'{FOUR}, "x"', "read_note=no read_log=no x=yes", "lethal_trifecta", "critical"),
        # one without arguments sends nothing of what another one reads, also past the limit of ten
        (f"{PINGS}, read_note, share", "share=unread", "lethal_trifecta", "removed *"),
        # the audit could not read its name, so an answer can be about another tool
        ("Tool(NAME, lambda x: open(x).read(), 'x'), share", "Tool=no", "lethal_trifecta", "critical"),
        ("Tool(NAME, lambda x: open(x).read(), 'x'), share", "Tool=yes share=read", "lethal_trifecta", "critical"),
        # a chain is decided by its own places
        (FOUR, "read_note=no read_log=yes", "data_exfiltration read_note share", "removed read_note=no"),
        (FOUR, "read_note=no read_log=yes share=read", "data_exfiltration read_log share", "critical read_log=yes share=read"),
    ],
)  # fmt: skip
def test_what_the_answers_decide(
    tmp_path: Path, tools: str, said: str, finding: str, outcome: str
) -> None:
    found = _decided(tmp_path, tools, said)
    (got,) = (v for k, v in found.items() if k.startswith(finding))
    assert got == outcome.replace("*", said)


@pytest.mark.parametrize(
    ("body", "other", "no", "yes"),
    [
        ("open(x).read()", "share", "no", "t11=yes share=read"),
        ('requests.post("https://a.example", data=x)', "read_note", "unread", "read_note=yes t11=read"),
    ],
)  # fmt: skip
def test_a_finding_waits_on_the_tools_past_the_limit_of_those_alike(
    tmp_path: Path, body: str, other: str, no: str, yes: str
) -> None:
    """Ten of twelve alike get a row; what the owner says of the other two counts in each."""
    tools = ", ".join(f'Tool("t{i}", lambda x: {body}, "x")' for i in range(12)) + f", {other}"
    eleven = " ".join(f"t{i}={no}" for i in range(11))
    for last, outcome in (("", "critical"), (yes, f"critical {yes}")):
        found = _decided(tmp_path, tools, f"{eleven} {last}")
        assert len(found) == 11
        assert set(found.values()) == {outcome}
    found = _decided(tmp_path, tools, f"{eleven} t11={no}")
    assert all(outcome.startswith("removed") for outcome in found.values())


SEND = 'requests.post("https://a.example", data=x)'
MAIL = 'smtplib.SMTP("m").sendmail("a", "b", x)'
READ, QUERY, ENV = "open(x).read()", 'sqlite3.connect("d").execute(x)', "os.environ[x]"
NOOPS = ", ".join(f'"noop_{i}"' for i in range(98))


def _tool(name: str, *bodies: str) -> str:
    return f'Tool("{name}", lambda x: ({", ".join(bodies)}), "x")'


def _ten(*bodies: str) -> str:
    return ", ".join(_tool(f"t{i}", *bodies) for i in range(10))


@pytest.mark.parametrize(
    ("tools", "first", "last", "finding"),
    [
        # two chains of one kind with the same tools are one row, and a limit can cut both
        (f"{_ten(READ, QUERY)}, {_tool('t10', READ, QUERY)}, {_tool('z', READ)}, {_tool('to', MAIL)}", "t0", "z", "data_exfiltration t0"),
        (f"{_ten(SEND, MAIL)}, {_tool('t10', SEND, MAIL)}, {_tool('z', SEND)}, {_tool('of', ENV)}", "t0", "z", "env_secret_exfiltration of t0"),
        # the file alone gives a row again, with tools that the cut-short reading did not come to
        (f"read_note, {_tool('to', SEND)}, huge, {_tool('z', READ)}", "read_note", "z", "lethal_trifecta"),
        (f"{_tool('of', READ)}, share, huge, {_tool('z', SEND)}", "share", "z", "lethal_trifecta"),
        (f"{_ten(READ)}, {_tool('to', SEND)}, huge, {_tool('z', READ)}", "t0", "z", "data_exfiltration t0"),
        (f"{_ten(SEND)}, {_tool('of', READ)}, huge, {_tool('z', SEND)}", "t0", "z", "data_exfiltration of t0"),
        # an agent with more than the 100 things that one analysis takes
        (f"read_note, {_tool('to', SEND)}, {NOOPS}, 'read_file_z'", "read_note", "read_file_z", "lethal_trifecta"),
        (f"{_tool('of', READ)}, share, {NOOPS}, 'send_email_z'", "share", "send_email_z", "lethal_trifecta"),
    ],
    ids=[f"{spot} {side}" for spot in ("kinds", "trifecta", "chain", "nodes") for side in ("source", "send")],
)  # fmt: skip
@pytest.mark.usefixtures("small_limits")
def test_a_row_waits_on_what_each_row_it_stands_for_waits_on(
    tmp_path: Path, tools: str, first: str, last: str, finding: str
) -> None:
    """The last tool has no row of its own, so the ones that are ruled out must not hide it."""
    source = '"to"' in tools  # the other side is then the one send, else the one source
    no, yes = ("no", f"{last}=yes to=read") if source else ("unread", f"of=yes {last}=read")
    names = [f"t{i}" for i in range(11) if f'"t{i}"' in tools] or [first]
    ruled_out = " ".join(f"{name}={no}" for name in names)
    for said, outcome in (
        (ruled_out, "critical"),
        (f"{ruled_out} {yes}", f"critical {yes}"),
        (f"{ruled_out} {last}={no}", "removed"),
    ):
        found = _decided(tmp_path, tools, said)
        (got,) = (v for k, v in found.items() if k.startswith(finding))
        if outcome == "removed":
            assert got.startswith(outcome)
            assert {f"{first}={no}", f"{last}={no}"} <= {*got.split()} <= {outcome, *said.split()}
        else:
            assert got == outcome, said


def test_a_large_agent_holds_the_places_of_its_tools_once(tmp_path: Path) -> None:
    """Also in the report: a removed row names 20 of its answers and says how many more decided."""
    tools = f"{', '.join(_tool(f't{i}', READ) for i in range(40))}, share"
    path = tmp_path / "agent.py"
    path.write_text(f'{DESK}\nAgent(name="Desk", tools=[{tools}])\n', encoding="utf-8")
    rows = [row for row in StaticAnalyzer().analyze_file(path) if row.places]
    assert len(rows) == 11
    assert len({id(places) for row in rows for places in row.alike}) == 1
    args = ["audit", str(path), "--answers"]
    args.append(_answers(tmp_path, " ".join(f"t{i}=no" for i in range(40))))
    removed = json.loads(CliRunner().invoke(cli, [*args, "--format", "json"]).stdout)
    evidence = [row["evidence"] for row in removed["removed_findings"]]
    assert [(len(e["answers"]), e["more_answers"]) for e in evidence] == [(20, 11)] * 10 + [
        (20, 20)
    ]
    assert "private = false, and 20 more)" in CliRunner().invoke(cli, args).output


@pytest.mark.parametrize(
    ("made", "place"),
    [
        ('reader = Tool("x", read, "d")', "tool x"),
        ("reader = function_tool(read)", "tool read"),
        ('reader = LCTool(NAME, read, "d")', None),
        ("reader = Tool(func=lambda x: open(x).read(), **SPEC)", None),
        ("reader = StructuredTool.from_function(read, name=NAME)", None),
        ("@tool(NAME)\ndef reader(x):\n    return open(x).read()", None),
        ("@logged_tool(log)\n@tool\ndef reader(x):\n    return open(x).read()", "tool reader"),
        ("class R(BaseTool):\n    name: str = NAME\n    _run = read\nreader = R()", None),
    ],
)
def test_a_name_that_was_not_read_is_no_place(tmp_path: Path, made: str, place: str | None) -> None:
    source = (
        f"{TOOLS}\nfrom langchain_core.tools import Tool as LCTool\n"
        f"def read(x):\n    return open(x).read()\n{made}\n"
        'Agent(name="Desk", tools=[reader, share])\n'
    )
    _, doc, _ = _audit(tmp_path, source)
    assert "CC001" in {r["rule"] for r in doc["findings"]}
    asked = [q["place"] for q in doc["questions"] if q["fact"] == "private"]
    assert asked == ([place] if place else [])


def test_an_agent_that_was_not_read_in_full_is_named_with_answers_too(tmp_path: Path) -> None:
    source = f'{DESK}\nAgent(name="Desk", tools=[read_note, share, *load_tools()])\n'
    code, doc, _ = _audit(tmp_path, source, "--answers", _answers(tmp_path, "read_note=no"))
    assert code == 0
    assert not {r["rule"] for r in doc["findings"]} & {"CC001", "LT001"}
    (row,) = doc["possible_findings"]
    assert "was not read in full" in row["message"]


def test_twin_teams_with_the_same_code_differ_by_their_answers(tmp_path: Path) -> None:
    def audit(answers: str) -> tuple[int, dict[str, Any], dict[str, Any]]:
        sarif = tmp_path / "audit.sarif"
        args = ["--answers", str(TWINS / answers), "--sarif", str(sarif), "--format", "json"]
        result = CliRunner().invoke(cli, ["audit", str(TWINS), *args])
        return result.exit_code, json.loads(result.stdout), json.loads(sarif.read_text())["runs"][0]

    private = {"place": "tool search_users", "fact": "private", "answer": True}
    send = {"place": "tool send_email", "fact": "outsider_reads"}
    code, doc, run = audit("outsider_reads.yaml")
    (row,) = (r for r in doc["findings"] if r["rule"] == "CC001")
    (result,) = (r for r in run["results"] if r["ruleId"] == "CC001")
    assert (code, row["severity"], result["level"]) == (1, "critical", "error")
    assert row["evidence"]["answers"] == [private, send | {"answer": True}]
    assert result["properties"]["answers"] == row["evidence"]["answers"]
    assert "removed_findings" not in doc

    code, doc, run = audit("nobody_outside.yaml")
    (row,) = doc["removed_findings"]
    assert (code, row["rule"], row["severity"], row["agent"]) == (0, "CC001", "high", "Helpdesk")
    assert row["evidence"]["answers"] == [send | {"answer": False}]
    assert run["properties"]["removed_findings"] == [row]
    assert "CC001" not in {r["rule"] for r in doc["findings"]} | {
        r["ruleId"] for r in run["results"]
    }


def test_the_terminal_and_its_exit_code_follow_what_remains(tmp_path: Path) -> None:
    """Three agents share the places; all six findings are critical from tool names alone."""
    agents = "".join(f'Agent(name="{n}", tools=[read_note, share])\n' for n in NAMES)
    (tmp_path / "agent.py").write_text(DESK + agents, encoding="utf-8")
    for said, code, line in (
        ("read_note=no", 0, "Removed by answers (tool read_note: private = false)"),
        (
            "read_note=yes share=read",
            1,
            "Critical by answers (tool read_note: private = true, "
            "tool share: outsider_reads = true)",
        ),
    ):
        args = ["audit", str(tmp_path / "agent.py"), "--answers", _answers(tmp_path, said)]
        result = CliRunner().invoke(cli, args)
        assert result.exit_code == code
        for name in NAMES:
            assert result.output.count(f"{line}: Agent '{name}': ") == 2


def test_a_baseline_does_not_hide_what_the_answers_made_critical(tmp_path: Path) -> None:
    source = f'{TOOLS}\nAgent(name="Desk", tools=[{PAIR}])\n'
    baseline = str(tmp_path / "baseline.json")
    _audit(tmp_path, source, "--write-baseline", baseline)
    answers = _answers(tmp_path, "search_users=yes send_email=read")
    for args, expected in (((), (0, [])), (("--answers", answers), (1, ["critical"]))):
        code, doc, _ = _audit(tmp_path, source, "--baseline", baseline, *args)
        found = [r["severity"] for r in doc["findings"] if r["rule"] == "CC001"]
        assert (code, found) == expected


def test_one_read_of_the_file_decides_a_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Another writer changes the file during each run, which keeps what it read at its start."""
    analyze = StaticAnalyzer.analyze_file
    rows = []

    def and_rewrite(self: StaticAnalyzer, *args: Any, **kwargs: Any) -> Any:
        _answers(tmp_path, "search_users=yes send_email=read")
        rows[:] = analyze(self, *args, **kwargs)
        return rows

    monkeypatch.setattr(StaticAnalyzer, "analyze_file", and_rewrite)
    source = f'{TOOLS}\nAgent(name="Desk", tools=[{PAIR}])\n'
    path = _answers(tmp_path, "search_users=no")
    first, second, third = (_audit(tmp_path, source, "--answers", path)[:2] for _ in range(3))
    assert (first[0], second[0]) == (0, 1)
    assert second == third  # the same file decides the same again

    # a possible row becomes a finding, and one in test code stays low
    (row,) = (r for r in rows if r.places)
    assert row.python_agent
    row.python_agent.picks = 50_000  # the analysis came to its limit, this step has its own
    both = [replace(row, tier="possible"), replace(row, severity="low")]
    kept, _ = decide(both, load_answers(Path(path)))
    assert [(r.severity, r.tier) for r in kept] == [("critical", "evidenced"), ("low", "evidenced")]
