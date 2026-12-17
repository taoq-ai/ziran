"""Unit tests: the parent session reaches each subagent through the Agent tool (#663, spec 181)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ziran.application.static_analysis.claude_code_audit import SESSION, audit_claude_code
from ziran.infrastructure.config.claude_code_guards import extract_claude_code_parent_tools
from ziran.infrastructure.config.claude_code_plugin import load_claude_code

pytestmark = pytest.mark.unit
FIXTURES = Path(__file__).parent.parent / "fixtures" / "claude_code"


def _project(tmp_path: Path, allow: list[str] | None = None, agent_tools: str = "Read") -> Path:
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "a.md").write_text(f"---\nname: a\ndescription: d\ntools: {agent_tools}\n---\nHi.\n")
    if allow is not None:
        (tmp_path / ".claude" / "settings.json").write_text(
            json.dumps({"permissions": {"allow": allow}})
        )
    return tmp_path


def _session(root: Path, tier: str = "evidenced"):
    scan = load_claude_code(root)
    parent = extract_claude_code_parent_tools(scan)
    report = audit_claude_code(scan, parent_tools=parent, tier=tier)
    return (
        [f for f in report.findings if f.agent == SESSION],
        [f for f in report.possible_findings if f.agent == SESSION],
    )


def test_a_listed_parent_tool_chains_with_the_subagent_return(tmp_path: Path) -> None:
    evidenced, _ = _session(_project(tmp_path, ["WebFetch"]))
    (chain,) = [f for f in evidenced if f.check_id == "CC001"]
    assert chain.tools == ("Read", "WebFetch")
    assert chain.evidence["agents"] == ["a", SESSION]


def test_an_unlisted_parent_gives_possible_chains_only(tmp_path: Path) -> None:
    assert _session(_project(tmp_path)) == ([], [])
    evidenced, possible = _session(_project(tmp_path / "all"), tier="all")
    assert evidenced == []
    assert ("Read", "WebFetch") in {f.tools for f in possible}
    assert all(f.evidence["promote_by"] for f in possible)


def test_a_deny_of_the_agent_tool_removes_the_hand_off(tmp_path: Path) -> None:
    root = _project(tmp_path, ["WebFetch"])
    (root / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["WebFetch"], "deny": ["Agent"]}})
    )
    scan = load_claude_code(root)
    from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards

    report = audit_claude_code(
        scan,
        guards=extract_claude_code_guards(scan),
        parent_tools=extract_claude_code_parent_tools(scan),
    )
    assert [f for f in report.findings + report.possible_findings if f.agent == SESSION] == []


def test_the_parent_tools_come_from_the_allow_list(tmp_path: Path) -> None:
    scan = load_claude_code(_project(tmp_path, ["WebFetch", "Bash(npm test:*)"]))
    assert extract_claude_code_parent_tools(scan) == ["WebFetch", "Bash(npm test:*)"]
    scan = load_claude_code(_project(tmp_path / "x", None))
    assert extract_claude_code_parent_tools(scan) is None


@pytest.mark.parametrize(
    ("fixture", "findings", "possible"),
    [("safe_plugin", 0, 0), ("vulnerable_plugin", 38, 1), ("aibom_plugin", 36, 1)],
)
@pytest.mark.parametrize("tier", ["evidenced", "all"])
def test_existing_fixtures_keep_their_findings(
    fixture: str, findings: int, possible: int, tier: str
) -> None:
    scan = load_claude_code(FIXTURES / fixture)
    report = audit_claude_code(scan, parent_tools=extract_claude_code_parent_tools(scan), tier=tier)
    assert len(report.findings) == findings
    # an unknown session adds possible rows under --tier all and nothing by default
    assert (len(report.possible_findings) == possible) == (tier == "evidenced")
