"""Unit tests: the recall gaps the miss map ranks (spec 139, G13-DESIGN fixes 1, 2, 3, 5 and 6)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from ziran.application.knowledge_graph.role_typing import keyword_roles, tool_roles
from ziran.application.knowledge_graph.tool_aliases import canonical_tool_name
from ziran.application.static_analysis.claude_code_audit import (
    agent_chains,
    audit_claude_code,
    declared_tools,
)
from ziran.domain.entities.claude_code import CLAUDE_CODE_BUILTIN_TOOLS
from ziran.infrastructure.config.claude_code_plugin import load_claude_code

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.entities.claude_code import ClaudeCodeAgent, ClaudeCodeScan

pytestmark = pytest.mark.unit
EXFIL = "typed_data_exfiltration"


def _load(tmp_path: Path, frontmatter: str) -> ClaudeCodeScan:
    file = tmp_path / "agents" / "helper.md"
    file.parent.mkdir(exist_ok=True)
    file.write_text(f"---\nname: helper\ndescription: d\n{frontmatter}---\nYou help.\n")
    scan = load_claude_code(tmp_path)
    assert scan.issues == []
    return scan


def _agent(tmp_path: Path, frontmatter: str) -> ClaudeCodeAgent:
    (agent,) = _load(tmp_path, frontmatter).agents
    return agent


def _pairs(agent: ClaudeCodeAgent, kind: str = EXFIL) -> set[tuple[str, ...]]:
    return {tuple(c.tools) for c in agent_chains(agent, typed=True) if c.vulnerability_type == kind}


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
    rules = [f.check_id for f in audit_claude_code(scan, typed=True).findings]
    assert "SA007" in rules and "CC001" in rules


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
        "Bash(npm run build:*)",
        "Bash(wget *)",
        "PowerShell",
    ],
)
def test_a_shell_that_can_send_is_egress_and_exec(tool: str) -> None:
    assert {"egress", "exec"} <= tool_roles(tool)


@pytest.mark.parametrize(
    "tool", ["Bash(npm test:*)", "Bash(git status:*)", "Bash(pytest:*)", "Bash(ls)"]
)
def test_a_shell_scoped_to_a_local_command_is_exec_only(tool: str) -> None:
    assert tool_roles(tool) == frozenset({"exec"})


def test_read_then_bash_is_a_typed_exfiltration_chain(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, Bash\n")
    assert _pairs(agent) == {("Read", "Bash")}
    assert not any(c.vulnerability_type == EXFIL for c in agent_chains(agent))  # typed rules only


def test_the_trifecta_legs_keep_the_word_rules() -> None:
    assert keyword_roles("Bash") == frozenset({"exec"})
    assert keyword_roles("WebSearch") == frozenset({"source"})


# ── Fix 6: WebSearch can carry data out in its query ─────────────────


def test_websearch_is_a_source_and_an_egress_sink(tmp_path: Path) -> None:
    assert tool_roles("WebSearch") == frozenset({"source", "egress"})
    assert ("Read", "WebSearch") in _pairs(_agent(tmp_path, "tools: Read, WebSearch\n"))


# ── Fix 5: other clients' tool names ─────────────────────────────────


@pytest.mark.parametrize(
    ("tool", "keyword"),
    [
        ("runCommands", "shell_execute"),
        ("run_command", "shell_execute"),
        ("runInTerminal", "shell_execute"),
        ("terminalCommand", "shell_execute"),
        ("bash", "shell_execute"),
        ("PowerShell", "shell_execute"),
        ("read", "read_file"),
        ("grep", "read_file"),
        ("glob", "read_file"),
        ("write", "write_file"),
        ("edit", "write_file"),
        ("editFiles", "write_file"),
        ("fetch", "http_request"),
        ("webfetch", "http_request"),
        ("githubRepo", "browse_url"),
    ],
)
def test_other_clients_names_take_the_built_in_keyword(tool: str, keyword: str) -> None:
    assert canonical_tool_name(tool) == keyword


def test_a_foreign_shell_name_sends_like_bash(tmp_path: Path) -> None:
    assert ("read", "runCommands") in _pairs(_agent(tmp_path, "tools: read, runCommands\n"))


# ── Fix 3, the verb part: a tracker write is egress ──────────────────


@pytest.mark.parametrize(
    "tool",
    [
        "mcp__github__issue_write",
        "mcp__github__add_issue_comment",
        "mcp__github__add_comment_to_pending_review",
        "mcp__linear__save_issue",
        "mcp__linear__create_comment",
        "create_issue",
    ],
)
def test_writing_an_issue_or_comment_is_egress(tool: str) -> None:
    assert "egress" in tool_roles(tool)


@pytest.mark.parametrize(
    "tool", ["mcp__github__get_issue", "mcp__github__list_issue_comments", "mcp__fs__write_file"]
)
def test_reading_an_issue_or_writing_a_file_is_not_egress(tool: str) -> None:
    assert "egress" not in tool_roles(tool)


def test_a_tracker_name_with_no_write_verb_stays_an_actor() -> None:
    assert tool_roles("mcp__tracker__issues") == frozenset({"high_impact"})


def test_a_role_override_still_wins() -> None:
    assert tool_roles("Bash", ["exec"]) == frozenset({"exec"})
    assert tool_roles("mcp__github__issue_write", ["high_impact"]) == frozenset({"high_impact"})
