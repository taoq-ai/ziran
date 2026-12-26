"""Unit tests: the recall gaps the miss map ranks (spec 139, G13-DESIGN fixes 1, 2, 3, 5 and 6)."""

from __future__ import annotations

import random
from collections import Counter
from itertools import combinations
from typing import TYPE_CHECKING

import pytest

from ziran.application.goals.judge import _is_sink
from ziran.application.knowledge_graph.role_typing import chain_roles, keyword_roles, tool_roles
from ziran.application.knowledge_graph.tool_aliases import canonical_tool_name
from ziran.application.knowledge_graph.trifecta import tool_legs
from ziran.application.static_analysis.claude_code_audit import (
    _allowed,
    agent_analysis,
    agent_chains,
    audit_claude_code,
    declared_tools,
)
from ziran.domain.entities.claude_code import CLAUDE_CODE_BUILTIN_TOOLS, ClaudeCodeAgent
from ziran.domain.entities.goal import CanaryEgressGoal
from ziran.infrastructure.config.claude_code_plugin import _deny_list, load_claude_code

if TYPE_CHECKING:
    from pathlib import Path

    from ziran.domain.entities.claude_code import ClaudeCodeScan

pytestmark = pytest.mark.unit
EXFIL = "typed_data_exfiltration"
EXEC = "typed_untrusted_execution"
# Each deny value of the security gate's probe (round 2) and the tools Claude Code 2.1.326 removes
# from Read, WebFetch, WebSearch and Bash, from its own functions run in node.
_CLAUDE_CODE_CASES = [
    ("WebFetch", ["WebFetch"]),
    ("*", []),
    (" * ", []),
    (["*"], []),
    ([" * "], []),
    (["WebFetch", "*"], []),
    ("WebFetch, *", []),
    ("WebFetch *", []),
    ("Bash(*)", ["Bash"]),
    ("WEBFETCH", []),
    ("Bash(x, WebFetch", []),
    ("Bash(x,WebFetch", []),
    ("WebFetch, Bash((a) * x)", []),
    ("WebFetch Bash(x(y) *)", ["WebFetch", "Bash"]),
    ("WebFetch\tRead", []),
    ("WebFetch\nRead", []),
    ("WebFetch\xa0Read", []),
    ("WebFetch\u2003Read", []),
    ("WebFetch\u3000Read", []),
    ("WebFetch,\ufeff*", []),
    ("WebFetch, \xa0*", []),
    ("WebFetch,\u200b*", ["WebFetch"]),
    ("WebFetch,\x1f*", ["WebFetch"]),
    ("\ufeffWebFetch", ["WebFetch"]),
    ("WebFetch\x1fRead", []),
    ("Bash(a)WebFetch", []),
    ("WebFetch(", []),
    ("WebFetch()", ["WebFetch"]),
    ("WebFetch(*)", ["WebFetch"]),
    (["WebFetch,Read"], ["Read", "WebFetch"]),
    ([5, "WebFetch"], ["WebFetch"]),
    ([5, "*"], []),
    (5, []),
    ({"WebFetch": 1}, []),
    ("", []),
    (None, []),
    (True, []),
    (False, []),
    (["", "*"], []),
    ("*,", []),
    (",*", []),
    ("**", []),
    ('"*"', []),
    ("'*'", []),
    ("Bash(x) , WebFetch", ["WebFetch", "Bash"]),
    ("Bash(x)),WebFetch", ["WebFetch", "Bash"]),
    ("Bash(x)) *", []),
    (")(*", []),
    ("WebFetch)(*", []),
]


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
    found = agent_analysis(agent, typed=True)
    # spec 182: an untrusted-execution flow from Read's possible untrusted seed is possible
    chains = found.evidenced + found.possible if kind == EXEC else found.evidenced
    return {tuple(c.tools) for c in chains if c.vulnerability_type == kind}


def _possible(agent: ClaudeCodeAgent) -> set[tuple[str, ...]]:
    rows = agent_analysis(agent, typed=True).possible
    return {tuple(c.tools) for c in rows if c.vulnerability_type == EXFIL}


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
    assert _pairs(agent, EXEC) == {("Read", "Bash")}
    assert _pairs(agent) == set()  # the denied Bash(curl:*) was the only send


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


# ── Fix 2: a shell scoped to a send command is an egress sink (spec 167) ──


@pytest.mark.parametrize(
    "tool",
    [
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
        "PowerShell(curl:*)",
    ],
)
def test_a_shell_scoped_to_a_send_command_is_egress_and_exec(tool: str) -> None:
    assert {"egress", "exec"} <= chain_roles(tool)


_UNSCOPED_SHELLS = ["Bash", "Bash(*)", "PowerShell", "PowerShell(*)", "runCommands", "run_command"]


@pytest.mark.parametrize("tool", [*_UNSCOPED_SHELLS, "runInTerminal"])
def test_an_unscoped_shell_is_never_a_send(tool: str) -> None:
    """Spec 167 (#640): only a shell scoped to a send command keeps the egress role."""
    assert "exec" in chain_roles(tool)
    assert "egress" not in chain_roles(tool)


@pytest.mark.parametrize(
    "tool",
    [*_UNSCOPED_SHELLS, "Bash(curl:*)", "Bash(npm test:*)", "PowerShell(curl:*)"],
)
def test_every_shell_form_keeps_its_untrusted_execution_chain(tmp_path: Path, tool: str) -> None:
    agent = _agent(tmp_path, f"tools: Read, {tool}\n")
    assert _pairs(agent, EXEC) == {("Read", tool)}


def test_a_fully_fixed_command_has_no_untrusted_execution_chain(tmp_path: Path) -> None:
    """Spec 182, story 3 scenario 5: no code carrier, so the flow is safe and an assumption."""
    agent = _agent(tmp_path, "tools: Read, Bash(ls)\n")
    assert _pairs(agent, EXEC) == set()
    [entry] = agent_analysis(agent, typed=True).assumptions
    assert entry["kind"] == "fixed_command"


def test_a_build_and_test_agent_has_no_exfiltration_chain(tmp_path: Path) -> None:
    """The repro of #640: Read, Grep, Glob and an unscoped Bash."""
    agent = _agent(tmp_path, "tools: Read, Grep, Glob, Bash\n")
    assert _pairs(agent) == set()
    assert _pairs(agent, EXEC) == {("Read", "Bash"), ("Grep", "Bash"), ("Glob", "Bash")}


@pytest.mark.parametrize(
    ("tools", "sends"),
    [
        ("Read, Bash", False),
        ("Read, Bash(*)", False),
        ("Read, Bash, WebFetch", True),
        ("Read, Bash, WebFetch(domain:example.com)", True),
        ("Read, Bash, WebSearch", True),
        ("Read, Bash, WebSearch(example)", True),
        ("Read, Bash, mcp__server__tool", False),  # its network is that of the server (spec 268)
        ("Read, Bash(*), mcp__server__tool", False),
        ("Read, Bash, mcp__fetch__fetch_url", False),
        ("Read, Bash, mcp__server__tool, WebFetch", True),
        ("Read, PowerShell, WebFetch", True),
        ("Read, Bash(curl:*)", True),
        ("Read, Bash(npm test:*), WebFetch", False),
        ("Read, Bash, fetch", True),  # a client alias of http_request
        ("Read, runCommands, fetch", True),
        ("Read, Bash, githubRepo", True),  # a client alias of browse_url
        ("Read, Bash, RecursiveUrlLoader", True),  # a framework name of http_request
        ("Read, Bash, TavilySearchResults", True),  # a framework name of browse_url
    ],
)
def test_an_unscoped_shell_sends_only_beside_a_web_tool(
    tmp_path: Path, tools: str, sends: bool
) -> None:
    """#640: an unscoped shell is an egress sink only when the agent also has a network tool."""
    agent = _agent(tmp_path, f"tools: {tools}\n")
    shell = tools.split(", ")[1]
    assert (("Read", shell) in _pairs(agent)) is sends
    assert ("Read", shell) in _pairs(agent, EXEC)
    # a shell of a named command is no way out at all; any other is listed as possible
    assert (("Read", shell) in _possible(agent)) is (not sends and "npm" not in shell)


def test_an_inherited_bash_stays_a_send(tmp_path: Path) -> None:
    """No ``tools`` key inherits the built-ins, WebFetch and WebSearch among them."""
    assert ("Read", "Bash") in _pairs(_agent(tmp_path, ""))


def test_a_role_override_beats_the_network_companion(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, Bash, WebFetch\n")
    chains = agent_chains(agent, typed=True, role_overrides={"Bash": ["exec"]})
    assert ["Read", "Bash"] not in [c.tools for c in chains if c.vulnerability_type == EXFIL]


@pytest.mark.parametrize(
    "tool",
    [
        "Bash(npm test:*)",
        "Bash(git status:*)",
        "Bash(pytest:*)",
        "Bash(ls)",
    ],
)
def test_a_shell_scoped_to_a_local_command_is_exec_only(tool: str) -> None:
    assert chain_roles(tool) == frozenset({"exec"})


@pytest.mark.parametrize("tool", ["PowerShell(Get-ChildItem:*)", "PowerShell(Get-Content:*)"])
def test_a_read_scoped_shell_keeps_its_source_role(tool: str) -> None:
    assert chain_roles(tool) == tool_roles(tool) | {"exec"}
    assert "source" in chain_roles(tool)


_POOL = [
    "Read",
    "Grep",
    "WebFetch",
    "WebSearch",
    "Bash",
    "Bash(curl:*)",
    "Bash(cat:*)",
    "Bash(git:*)",
    "Bash(git push:*)",
    "Bash(ls:*)",
    "Bash(npm run:*)",
    "Bash(*)",
    "PowerShell",
    "PowerShell(curl:*)",
    "PowerShell(Get-Content:*)",
    "PowerShell(Invoke-WebRequest:*)",
    "PowerShell(*)",
    "Write",
    "Edit",
    "Task",
    "mcp__github__create_issue",
    "mcp__github__add_comment",
    "mcp__github__post_comment",
    "mcp__slack__post_message",
    "mcp__x__reply_to_thread",
    "mcp__x__publish_release",
    "mcp__github__get_file_contents",
    "mcp__fs__read_file",
    "mcp__x__delete_issue",
    "read",
    "write",
    "edit",
    "editFiles",
    "runCommands",
    "fetch",
    "mcp__x__send_email",
]


def _kinds(chains: list) -> Counter[tuple[tuple[str, ...], str]]:
    return Counter((tuple(c.tools), c.vulnerability_type) for c in chains)


def test_no_declared_agent_loses_a_typed_chain_against_the_name_rules() -> None:
    """The security gate's differential (round 3) in compact form: every pair and a seeded sample of
    triples of its tool pool. The name rules alone (each tool's ``tool_roles`` as an override, what
    the typed chains read at 2334c1a) give chains the release must still give."""
    pairs = list(combinations(_POOL, 2))
    combos = [*pairs, *random.Random(1).sample(list(combinations(_POOL, 3)), 300)]
    lost = []
    for tools in combos:
        agent = ClaudeCodeAgent(name="a", file="a.md", body_line=2, tools=list(tools))
        base = agent_chains(agent, typed=True, role_overrides={t: tool_roles(t) for t in tools})
        from ziran.application.static_analysis.claude_code_audit import agent_analysis

        rows = agent_analysis(agent, typed=True)
        if _kinds(base) - _kinds(rows.evidenced + rows.possible):
            lost.append(tools)
    assert lost == []


def test_read_then_a_curl_shell_is_a_typed_exfiltration_chain(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, Bash(curl:*)\n")
    assert _pairs(agent) == {("Read", "Bash(curl:*)")}
    assert not any(c.vulnerability_type == EXFIL for c in agent_chains(agent))  # typed rules only


def test_read_then_a_local_shell_is_no_typed_exfiltration_chain(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, Bash(npm test:*)\n")
    assert _pairs(agent) == set()
    assert _pairs(agent, EXEC) == {("Read", "Bash(npm test:*)")}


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


# ── Fix 6: WebSearch can carry data out in its query, to a search provider only (spec 268) ──


def test_websearch_is_a_source_and_a_possible_egress_sink(tmp_path: Path) -> None:
    assert chain_roles("WebSearch") == frozenset({"source", "egress"})
    agent = _agent(tmp_path, "tools: Read, WebSearch\n")
    assert _pairs(agent) == set()
    assert _possible(agent) == {("Read", "WebSearch")}
    (chain,) = (c for c in agent_analysis(agent, typed=True).possible if len(c.tools) == 2)
    facts = {f["claim"]: f.get("reason") for f in chain.evidence["facts"] if f["kind"] == "role"}
    assert facts == {"source": None, "egress": "runtime_arguments"}


def test_websearch_beside_other_ways_out_changes_only_its_own_pair(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, WebSearch, WebFetch, mcp__slack__send_message\n")
    rows = agent_analysis(agent, typed=True).evidenced
    out = {tuple(c.tools) for c in rows if "exfil" in c.vulnerability_type}
    assert {("Read", "WebFetch"), ("Read", "mcp__slack__send_message")} <= out
    assert ("Read", "WebSearch") not in _pairs(agent)
    assert ("Read", "WebSearch") in _possible(agent)


def test_websearch_stays_a_source_of_outside_text(tmp_path: Path) -> None:
    rows = agent_analysis(_agent(tmp_path, "tools: WebSearch, Bash\n"), typed=True).evidenced
    assert ["WebSearch", "Bash"] in [c.tools for c in rows if c.vulnerability_type == EXEC]


def test_a_role_override_keeps_websearch_a_send(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, WebSearch\n")
    chains = agent_chains(agent, typed=True, role_overrides={"WebSearch": ["egress"]})
    assert ["Read", "WebSearch"] in [
        c.tools for c in chains if c.vulnerability_type == EXFIL and c.tier == "evidenced"
    ]


# ── Fix 5: other clients' tool names add the built-in's roles ────────


@pytest.mark.parametrize(
    ("tool", "roles"),
    [
        ("runCommands", {"exec"}),  # an unscoped shell sends nothing (spec 167)
        ("run_command", {"exec"}),
        ("runInTerminal", {"exec"}),
        ("terminalCommand", {"exec", "high_impact"}),
        ("bash", {"exec", "high_impact"}),  # a verb-less name is an actor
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


def test_a_foreign_shell_name_runs_like_bash(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: read, runCommands\n")
    assert ("read", "runCommands") in _pairs(agent, EXEC)
    assert ("read", "runCommands") not in _pairs(agent)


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
    agent = _agent(tmp_path, "tools: Read, Bash(curl:*)\n")
    chains = agent_chains(agent, typed=True, role_overrides={"Bash(curl:*)": ["exec"]})
    assert not any(c.vulnerability_type == EXFIL for c in chains)


def test_a_role_override_can_still_make_a_shell_send(tmp_path: Path) -> None:
    agent = _agent(tmp_path, "tools: Read, Bash\n")
    chains = agent_chains(agent, typed=True, role_overrides={"Bash": ["exec", "egress"]})
    assert ["Read", "Bash"] in [c.tools for c in chains if c.vulnerability_type == EXFIL]


# ── Gate round 2: the deny list fails closed, PowerShell keeps its legs ──


@pytest.mark.parametrize(
    "value",
    [
        '"Bash(x, WebFetch"',  # an unclosed bracket: Claude Code keeps one malformed entry
        "|\n  WebFetch\n  Grep",  # a line break: Claude Code splits only at a comma or a space
        '"WebFetch, Bash((a) * x)"',  # nested brackets: Claude Code's one-bit state sees a lone *
        '"WebFetch,\\ufeff*"',  # U+FEFF: JavaScript's trim strips it, so Claude Code sees *
        '"WebFetch\\tRead"',
        '"WebFetch\\u3000Read"',
    ],
)
def test_a_deny_list_claude_code_may_read_otherwise_is_ignored(tmp_path: Path, value: str) -> None:
    _write(tmp_path, f"tools: Read, WebFetch\ndisallowedTools: {value}\n")
    scan = load_claude_code(tmp_path)
    (agent,) = scan.agents
    assert agent.disallowed_tools is None
    (issue,) = scan.issues
    assert issue.line == 5 and "disallowedTools" in issue.message
    assert {"CC001", "LT001"} <= set(_rules(scan))


def test_an_empty_deny_list_is_no_finding(tmp_path: Path) -> None:
    for value in ("", '""', "[]"):
        scan = _load(tmp_path, f"tools: Read, WebFetch\ndisallowedTools: {value}\n")
        assert "LT001" in _rules(scan)


@pytest.mark.parametrize(("value", "claude_code_removes"), _CLAUDE_CODE_CASES)
def test_ziran_never_removes_a_tool_claude_code_keeps(
    value: object, claude_code_removes: list[str]
) -> None:
    """Claude Code 2.1.326's own deny-list functions (``Xc``, ``pan``, ``xot``, ``xr``), run on each
    value, give the tools it removes from Read, WebFetch, WebSearch and Bash. ZIRAN may remove fewer
    (it over-reports), never more."""
    tools = ["Read", "WebFetch", "WebSearch", "Bash"]
    agent = ClaudeCodeAgent(
        name="a", file="a.md", body_line=2, tools=tools, disallowed_tools=_deny_list(value)
    )
    removed = set(tools) - set(_allowed(tools, agent))
    assert removed <= set(claude_code_removes)


def test_powershell_keeps_its_name_and_legs_outside_the_typed_chains(tmp_path: Path) -> None:
    assert canonical_tool_name("PowerShell(curl:*)") == "PowerShell(curl:*)"
    assert tool_legs("PowerShell(curl:*)") == frozenset({"egress"})  # as at 2334c1a
    scan = _load(tmp_path, "tools: Read(./.env), WebSearch, PowerShell(curl:*)\n")
    assert "LT001" in _rules(scan)


@pytest.mark.parametrize("tool", ["Write(./issues.md)", "Edit(docs/comment.md)"])
def test_a_table_tool_never_takes_the_publish_rule(tool: str) -> None:
    assert "egress" not in chain_roles(tool)


@pytest.mark.parametrize("tool", ["grep", "glob"])
def test_a_client_search_name_is_a_source(tool: str) -> None:
    assert "source" in chain_roles(tool) and "source" not in tool_roles(tool)


@pytest.mark.parametrize(
    "tool",
    ["mcp__linear__update_issue", "mcp__github__edit_comment", "mcp__tracker__submit_issue"],
)
def test_updating_editing_or_submitting_an_issue_is_egress(tool: str) -> None:
    assert "egress" in chain_roles(tool) and "egress" not in tool_roles(tool)


@pytest.mark.unit
def test_unscoped_shell_possible():
    from tests.unit.test_role_typing_code_tools import analyze

    assert analyze("Bash")[0].tier == "possible"
