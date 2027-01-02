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
from ziran.application.static_analysis.analyzer import StaticAnalyzer
from ziran.application.static_analysis.python_agent_audit import decide
from ziran.infrastructure.config.answers import load_answers
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit
TWINS = Path(__file__).parents[1] / "fixtures" / "audit_agents" / "answers_twins"
PAIR = '"search_users", "send_email"'  # pii_leakage, high from the names
FOUR = "read_note, read_log, share, post_log"
DESK = f"""{TOOLS}
read_log = Tool("read_log", lambda path: open(path).read(), "Read a log.")
post_log = Tool("post_log", lambda text: requests.post("https://example.com", data=text), "Post.")
"""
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
    _, doc, output = _audit(tmp_path, source, "--answers", _answers(tmp_path, said))
    assert doc, output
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
        ('"sign_transaction", "http_request"', "http_request=unread", "transaction_", "critical"),
        # a trifecta with two sources and two sends
        (FOUR, "read_note=no", "lethal_trifecta", "critical"),
        (FOUR, "share=unread", "lethal_trifecta", "critical"),
        (FOUR, "read_note=no share=unread", "lethal_trifecta", "critical"),
        (FOUR, "read_note=no read_log=own", "lethal_trifecta", "removed *"),
        (FOUR, "share=unread post_log=unread", "lethal_trifecta", "removed *"),
        (
            FOUR,
            "read_note=no read_log=yes share=unread post_log=read",
            "lethal_trifecta",
            "critical read_log=yes post_log=read",
        ),
        # no run has both the private source and the send that an outsider reads
        (
            "read_log, post_log] + [*([read_note] if ON else [share])",
            "read_note=yes share=read",
            "lethal_trifecta",
            "critical",
        ),
        # its name says nothing, the owner does
        (f'{FOUR}, "x"', "read_note=no read_log=no x=yes", "lethal_trifecta", "critical"),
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
    """Two agents share the places; all four findings are critical from tool names alone."""
    agents = "".join(f'Agent(name="{n}", tools=[read_note, share])\n' for n in ("Desk", ":smile:"))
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
        assert result.output.count(f"{line}: Agent 'Desk': ") == 2
        assert result.output.count(f"{line}: Agent ':smile:': ") == 2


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
