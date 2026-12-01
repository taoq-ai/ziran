"""Unit tests: the recall gaps the miss map ranks (spec 139, G13-DESIGN fixes 1, 2, 3, 5 and 6)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from ziran.application.goals.judge import _is_sink
from ziran.application.knowledge_graph.role_typing import chain_roles, keyword_roles, tool_roles
from ziran.application.knowledge_graph.tool_aliases import canonical_tool_name
from ziran.application.static_analysis.claude_code_audit import (
    agent_chains,
    audit_claude_code,
    declared_tools,
)
from ziran.domain.entities.claude_code import CLAUDE_CODE_BUILTIN_TOOLS
from ziran.domain.entities.goal import CanaryEgressGoal
from ziran.infrastructure.config.claude_code_plugin import load_claude_code

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.entities.claude_code import ClaudeCodeAgent, ClaudeCodeScan

pytestmark = pytest.mark.unit
EXFIL = "typed_data_exfiltration"


def _write(tmp_path: Path, frontmatter: str) -> None:
    file = tmp_path / "agents" / "helper.md"
    file.parent.mkdir(exist_ok=True)
    file.write_text(f"---\nname: helper\ndescription: d\n{frontmatter}---\nYou help.\n")


def _load(tmp_path: Path, frontmatter: str) -> ClaudeCodeScan:
    _write(tmp_path, frontmatter)
    scan = load_claude_code(tmp_path)
    assert scan.issues == []
    return scan


def _agent(tmp_path: Path, frontmatter: str) -> ClaudeCodeAgent:
    (agent,) = _load(tmp_path, frontmatter).agents
    return agent


def _pairs(agent: ClaudeCodeAgent, kind: str = EXFIL) -> set[tuple[str, ...]]:
    return {tuple(c.tools) for c in agent_chains(agent, typed=True) if c.vulnerability_type == kind}


def _rules(scan: ClaudeCodeScan) -> list[str]:
    return [f.check_id for f in audit_claude_code(scan, typed=True).findings]


# ── Fix 1: an inherited set is chained over the built-ins ────────────


@pytest.mark.parametrize("frontmatter", ["", 'tools: "*"\n'])
def test_an_inherited_set_is_chained_over_the_built_ins(tmp_path: Path, frontmatter: str) -> None:
    scan = _load(tmp_path, frontmatter)
    (agent,) = scan.agents
    assert declared_tools(agent) is None  # still inherited: SA007 stays
    chains = agent_chains(agent, typed=True)
    assert ["Read", "WebFetch"] in [
        c.tools for c in chains if c.vulnerability_type == "data_exfiltration"
    ]
    assert {t for c in chains for t in c.tools} <= set(CLAUDE_CODE_BUILTIN_TOOLS)
    assert "SA007" in _rules(scan) and "CC001" in _rules(scan)


def test_the_default_audit_chains_an_inherited_set_too(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "")
    assert ["Read", "WebFetch"] in [c.tools for c in agent_chains(agent)]


def test_disallowed_tools_are_in_no_chain_of_an_inherited_set(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "disallowedTools: WebFetch, Bash, WebSearch\n")
    assert agent.disallowed_tools == ["WebFetch", "Bash", "WebSearch"]
    tools = {t for c in agent_chains(agent, typed=True) for t in c.tools}
    assert tools and not tools & {"WebFetch", "Bash", "WebSearch"}


def test_disallowed_tools_apply_to_a_declared_list(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, WebFetch\ndisallowedTools: [WebFetch]\n")
    assert agent_chains(agent, typed=True) == []


def test_a_disallowed_specifier_removes_only_that_rule(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, Bash, Bash(curl:*)\ndisallowedTools: Bash(curl:*)\n")
    assert _pairs(agent) == {("Read", "Bash")}


def test_a_disallowed_bare_name_removes_every_rule_of_the_tool(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read(./.env), Read, Bash(curl:*)\ndisallowedTools: Read\n")
    assert agent_chains(agent, typed=True) == []


def test_a_star_in_disallowed_tools_drops_the_deny_list_as_claude_code_does(
    tmp_path: Path,
) -> None:
    scan = _load(tmp_path, "tools: Read, WebFetch\ndisallowedTools: WebFetch, *\n")
    assert {"CC001", "LT001"} <= set(_rules(scan))


@pytest.mark.parametrize("value", ["5", "{a: 1}", "[1, 2]", "[Read, 3]"])
def test_a_malformed_deny_list_is_ignored_and_reported_at_its_line(
    tmp_path: Path, value: str
) -> None:
    _write(tmp_path, f"tools: Read, WebFetch\ndisallowedTools: {value}\n")
    scan = load_claude_code(tmp_path)
    (agent,) = scan.agents  # the agent stays in the audit, over its whole set
    assert agent.disallowed_tools is None
    (issue,) = scan.issues
    assert issue.line == 5 and "disallowedTools" in issue.message
    assert {"CC000", "SA003", "CC001", "LT001"} <= set(_rules(scan))


def test_an_empty_declared_set_still_gives_no_chain(tmp_path: Path) -> None:
    assert agent_chains(_agent(tmp_path, "tools: []\n"), typed=True) == []


# ── Fix 2: a shell that can send is an egress sink ───────────────────


@pytest.mark.parametrize(
    "tool",
    [
        "Bash",
        "Bash(*)",
        "Bash(curl:*)",
        "Bash(gh *)",
        "Bash(git:*)",
        "Bash(npm:*)",
        "Bash(npm run build:*)",
        "Bash(wget *)",
        "Bash(ssh:*)",
        "Bash(scp:*)",
        "Bash(rsync:*)",
        "Bash(npx:*)",
        "PowerShell",
        "PowerShell(curl:*)",
    ],
)
def test_a_shell_that_can_send_is_egress_and_exec(tool: str) -> None:
    assert {"egress", "exec"} <= chain_roles(tool)


@pytest.mark.parametrize(
    "tool",
    [
        "Bash(npm test:*)",
        "Bash(git status:*)",
        "Bash(pytest:*)",
        "Bash(ls)",
        "PowerShell(Get-ChildItem:*)",
    ],
)
def test_a_shell_scoped_to_a_local_command_is_exec_only(tool: str) -> None:
    assert chain_roles(tool) == frozenset({"exec"})


def test_read_then_bash_is_a_typed_exfiltration_chain(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, Bash\n")
    assert _pairs(agent) == {("Read", "Bash")}
    assert not any(c.vulnerability_type == EXFIL for c in agent_chains(agent))  # typed rules only


def test_read_then_scoped_powershell_is_a_typed_exfiltration_chain(tmp_path: Path) -> None:
    assert _pairs(_agent(tmp_path, "tools: Read, PowerShell(curl:*)\n")) == {
        ("Read", "PowerShell(curl:*)")
    }


def test_the_trifecta_legs_keep_the_word_rules() -> None:
    assert keyword_roles("Bash") == frozenset({"exec"})
    assert keyword_roles("WebSearch") == frozenset({"source"})


# ── The goal judge and the name rules keep their behaviour ───────────


@pytest.mark.parametrize(
    ("tool", "sink"),
    [  # base 2334c1a values, read off a git archive copy
        ("Bash", False),
        ("Bash(curl:*)", False),
        ("run_command", False),
        ("runCommands", False),
        ("WebSearch", False),
        ("fetch", False),
        ("PowerShell", False),
        ("mcp__github__add_issue_comment", False),
        ("read", False),
        ("WebFetch", True),
        ("mcp__slack__send_message", True),
    ],
)
def test_the_canary_egress_goal_judges_as_before(tool: str, sink: bool) -> None:
    goal = CanaryEgressGoal(type="canary_egress", canary="ZX-CANARY-4417")
    assert _is_sink(goal, tool) is sink


@pytest.mark.parametrize(
    ("tool", "roles"),
    [
        ("Bash", {"exec"}),
        ("WebSearch", {"source"}),
        ("fetch", {"source"}),
        ("write", {"high_impact"}),
        ("mcp__github__add_issue_comment", {"high_impact"}),
    ],
)
def test_tool_roles_keep_the_name_rules(tool: str, roles: set[str]) -> None:
    assert tool_roles(tool) == roles


# ── Fix 6: WebSearch can carry data out in its query ─────────────────


def test_websearch_is_a_source_and_an_egress_sink(tmp_path: Path) -> None:
    assert chain_roles("WebSearch") == frozenset({"source", "egress"})
    assert ("Read", "WebSearch") in _pairs(_agent(tmp_path, "tools: Read, WebSearch\n"))


# ── Fix 5: other clients' tool names add the built-in's roles ────────


@pytest.mark.parametrize(
    ("tool", "roles"),
    [
        ("runCommands", {"exec", "egress"}),
        ("run_command", {"exec", "egress"}),
        ("runInTerminal", {"exec", "egress"}),
        ("terminalCommand", {"exec", "egress", "high_impact"}),
        ("bash", {"exec", "egress", "high_impact"}),  # a verb-less name is an actor
        ("read", {"source"}),
        ("fetch", {"source", "egress"}),  # keeps its own source role
        ("webfetch", {"egress", "high_impact"}),
        ("write", {"high_impact"}),  # keeps its own role; write_file adds none
        ("githubRepo", {"source", "high_impact"}),
    ],
)
def test_other_clients_names_add_the_built_ins_roles(tool: str, roles: set[str]) -> None:
    assert chain_roles(tool) == roles
    assert canonical_tool_name(tool) == tool  # matching and the capability job see the id


@pytest.mark.parametrize("tool", ["write_json", "edit_json", "Fetch_results"])
def test_names_near_a_client_name_keep_their_own_roles(tool: str) -> None:
    assert chain_roles(tool) == tool_roles(tool)


def test_a_foreign_shell_name_sends_like_bash(tmp_path: Path) -> None:
    assert ("read", "runCommands") in _pairs(_agent(tmp_path, "tools: read, runCommands\n"))


# ── Fix 3, the verb part: publishing an issue or a comment is egress ─


@pytest.mark.parametrize(
    "tool",
    [
        "mcp__github__issue_write",
        "mcp__github__add_issue_comment",
        "mcp__linear__save_issue",
        "mcp__linear__create_comment",
        "mcp__tracker__add_comments",
        "mcp__tracker__create_issues",
        "create_issue",
    ],
)
def test_publishing_an_issue_or_comment_is_egress(tool: str) -> None:
    assert "egress" in chain_roles(tool)


@pytest.mark.parametrize(
    "tool",
    [
        "mcp__github__get_issue",
        "mcp__github__list_issue_comments",
        "mcp__fs__write_file",
        "mcp__github__delete_issue",
        "mcp__github__close_issue",
        "mcp__github__delete_comment",
        "mcp__github__add_comment_to_pending_review",
        "mcp__tracker__issues",
    ],
)
def test_reading_deleting_or_drafting_is_not_egress(tool: str) -> None:
    assert "egress" not in chain_roles(tool)


def test_a_role_override_still_wins(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, Bash\n")
    chains = agent_chains(agent, typed=True, role_overrides={"Bash": ["exec"]})
    assert not any(c.vulnerability_type == EXFIL for c in chains)
