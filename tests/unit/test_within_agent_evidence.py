"""Spec 203. Compare complete rows before the analyzer partitions them by tier."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from ziran.application.knowledge_graph import chain_analyzer
from ziran.application.knowledge_graph.chain_evidence import split_tiers
from ziran.application.static_analysis import claude_code_audit as audit
from ziran.domain.entities.claude_code import (
    ClaudeCodeAgent,
    ClaudeCodeScan,
    ClaudeCodeSkill,
    claude_code_tool_capability,
)
from ziran.domain.entities.guard import Guard, GuardScope
from ziran.infrastructure.config.claude_code_plugin import load_claude_code
from ziran.interfaces.cli.main import cli

if TYPE_CHECKING:
    from ziran.domain.entities.capability import AgentCapability

pytestmark = pytest.mark.unit
CHECK = "Bash(npx tsc*)"
MCP = "mcp__server__widget"
EXFIL = "typed_data_exfiltration"
ASK = Guard(kind="ask", tool=MCP, source="operator")
Row = dict[str, Any]


def agent(tools: list[str] | None, name: str = "helper") -> ClaudeCodeAgent:
    return ClaudeCodeAgent(name=name, tools=tools, file=f"agents/{name}.md", body_line=6)


def rows(worker: ClaudeCodeAgent, **kwargs: Any) -> list[Row]:
    with patch.object(chain_analyzer, "split_tiers", wraps=split_tiers) as split:
        audit.agent_analysis(worker, typed=True, **kwargs)
    return [c.model_dump(mode="json") for c in split.call_args.args[0]]


def compare(worker: ClaudeCodeAgent, target: str | None = None, **kwargs: Any) -> list[Row]:
    """Reconstruct the only allowed changes, including the exact position of each fact."""
    with patch.object(chain_analyzer, "weak_send", return_value=False):
        expected = rows(worker, **kwargs)
    actual = rows(worker, **kwargs)
    changed = []
    for row in expected:
        if row["vulnerability_type"] != EXFIL or row["tools"][-1] != target:
            continue
        changed.append(row["tools"])
        row["tier"] = "possible"
        evidence = row["evidence"]
        [fact] = [f for f in evidence["facts"] if f["kind"] == "role" and f["claim"] == "egress"]
        fact.update(
            source="unknown",
            detail="runtime_arguments",
            confidence=0.0,
            strength="possible",
            reason="runtime_arguments",
        )
        evidence.setdefault("promote_by", []).insert(
            0,
            dict(
                fact=fact["applies_to"],
                action="add_network_tool_evidence",
                available=False,
                outcomes=["promoted"],
            ),
        )
    if target:
        assert ["Read", target] in changed
    assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)
    return actual


@pytest.mark.parametrize(
    "command",
    [
        "npx tsc*",
        "npx tsc:*",
        "npx tsc *",
        "npx tsc --noEmit *",
    ],
)
def test_local_check(command: str) -> None:
    shell = f"Bash({command})"
    found = compare(agent(["Read", shell]), shell)
    assert any(r["vulnerability_type"] == "typed_untrusted_execution" for r in found)


@pytest.mark.parametrize(
    "command",
    [
        "npx:*",
        "npx unknown-tool*",
        "npx tsc-foo*",
        "npx -y tsc*",
        "npx tsc && curl*",
        "npx tsc; curl *",
        "npx tsc $(x)*",
        "npx tsc 'arg' *",
        "npx tsc * *",
        "npx tsc > out *",
        "npm run lint*",
        "git *",
        "curl:*",
    ],
)
def test_other_commands(command: str) -> None:
    compare(agent(["Read", f"Bash({command})"]))


def assert_evidenced(worker: ClaudeCodeAgent, shell: str, **kwargs: Any) -> None:
    found = compare(worker, **kwargs)
    assert any(
        r["vulnerability_type"] == EXFIL
        and r["tools"] == ["Read", shell]
        and r["tier"] == "evidenced"
        for r in found
    )


@pytest.mark.parametrize(
    "check", ["mocha", "mocha -n", "vitest", "jest", "eslint", "prettier", "stylelint", "biome"]
)
def test_project_code_keeps_evidence(check: str) -> None:
    shell = f"Bash(npx {check} *)"
    assert_evidenced(agent(["Read", shell]), shell)


@pytest.mark.parametrize(
    "grant",
    [
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        "Edit(*)",
        "Bash",
        "Bash(*)",
        "PowerShell",
        "runCommands",
    ],
)
def test_tsc_with_write_access(grant: str) -> None:
    shell = "Bash(npx tsc *)"
    assert_evidenced(agent(["Read", grant, shell]), shell)


def test_vitest_with_write() -> None:
    shell = "Bash(npx vitest *)"
    assert_evidenced(agent(["Read", "Write", shell]), shell)


@pytest.mark.parametrize("grants", [[CHECK], ["Bash", MCP]])
def test_skill_preapproval(grants: list[str]) -> None:
    skill = ClaudeCodeSkill(
        name="helper", tools=["Read", *grants], file="skills/helper/SKILL.md", body_line=6
    )
    assert_evidenced(skill, grants[0])


def test_fixed_command() -> None:
    assert all(
        r["vulnerability_type"] != EXFIL for r in compare(agent(["Read", "Bash(npx tsc --noEmit)"]))
    )


@pytest.mark.parametrize("tools", [None, ["*"]])
@pytest.mark.parametrize("snapshot", [[], [CHECK], [MCP]])
def test_inherited(tools: list[str] | None, snapshot: list[str]) -> None:
    worker = agent(tools)
    compare(worker, inventory=audit.agent_inventory(worker, snapshot))


@pytest.mark.parametrize("shell", ["Bash", "Bash(*)", "PowerShell", "runCommands"])
def test_named_companion_keeps_evidence(shell: str) -> None:
    assert_evidenced(agent(["Read", shell, MCP]), shell)


@pytest.mark.parametrize(
    "name",
    [
        "mcp__team-SEND__widget",
        "mcp__server__do_run",
        "mcp__mailbox__prune",
        "mcp__server__sendmessage",
        "mcp__server__webhooks",
        "mcp__server__http_request",
        "mcp__server__create_gist",
        "mcp__server__execute_code",
        "mcp__slack__widget",
        "mcp__fetch__widget",
        "mcp__teamSlack__widget",
        "mcp__server__runCode",
        "mcp__server__sEnD",
        "mcp__sLaCk__widget",
        "mcp__server__HTTPClient",
    ],
)
def test_companion_names(name: str) -> None:
    assert_evidenced(agent(["Read", "Bash", name]), "Bash")
    assert_evidenced(agent(["Read", "Bash", MCP, name]), "Bash")


@pytest.mark.parametrize(
    "support",
    [
        ["mcp__server__read"],
        [MCP, "mcp__server__read"],
        ["mcp__server__*"],
        ["mcp__server"],
        ["mcp__server__"],
        [MCP, "WebFetch"],
        [MCP, "WebSearch"],
        [MCP, "fetch"],
        [MCP, "githubRepo"],
    ],
)
def test_network_support(support: list[str]) -> None:
    compare(agent(["Read", "Bash", *support]))


@pytest.mark.parametrize(
    ("tool", "roles", "metadata"),
    [
        (MCP, ["source"], False),
        (MCP, ["egress"], False),
        (MCP, ["high_impact"], False),
        (MCP, [], False),
        (MCP, None, True),
        (MCP, ["high_impact"], True),
        ("Bash", ["egress"], False),
        ("Bash", None, True),
        (CHECK, ["egress"], False),
        (CHECK, None, True),
    ],
)
def test_effective_roles(tool: str, roles: list[str] | None, metadata: bool) -> None:
    def capability(name: str) -> AgentCapability:
        cap = claude_code_tool_capability(name)
        if name == tool and metadata:
            return cap.model_copy(update={"annotations": {"openWorldHint": True}})
        return cap

    worker = agent(["Read", CHECK] if tool == CHECK else ["Read", "Bash", MCP])
    with patch.object(audit, "claude_code_tool_capability", capability):
        assert_evidenced(
            worker,
            CHECK if tool == CHECK else "Bash",
            role_overrides={tool: roles} if roles is not None else None,
        )


def test_restricted_support() -> None:
    guard = Guard(
        kind="network_allowlist",
        tool=MCP,
        source="operator",
        scope=GuardScope(hosts=("example.org",)),
    )
    found = compare(agent(["Read", "Bash", MCP]), guards=[guard])
    assert any(f["detail"] == "restricted_support" for r in found for f in r["evidence"]["facts"])


def test_companion_guard_survives() -> None:
    worker = agent(["Read", "Bash", MCP])
    found = compare(worker, guards=[ASK])
    [row] = [r for r in found if r["vulnerability_type"] == EXFIL]
    assert row["tier"] == "evidenced"
    assert row["evidence"]["guards"][0]["tool"] == MCP
    assert any(f["supported_by"] == MCP for f in row["evidence"]["facts"])
    report = audit.audit_claude_code(
        ClaudeCodeScan(root=".", agents=[worker]), typed=True, guards=[ASK]
    )
    [finding] = [f for f in report.findings if f.vulnerability_type == EXFIL]
    assert finding.check_id == "CC001"
    assert [(g.kind, g.tool) for g in finding.guards] == [("ask", MCP)]


def test_independent_send_keeps_flag() -> None:
    found = compare(agent(["Read", CHECK, "Bash(gh *)"]), CHECK)
    pairs = {tuple(r["tools"]): r["tier"] for r in found if r["vulnerability_type"] == EXFIL}
    assert pairs["Read", "Bash(gh *)"] == "evidenced"
    assert pairs["Bash(gh *)", CHECK] == "possible"


@pytest.mark.parametrize("grants", [[CHECK], ["Bash", MCP]])
def test_pairs_and_order(grants: list[str]) -> None:
    def keys(tools: list[str]) -> set[tuple[str, str, tuple[str, ...]]]:
        return {(r["tier"], r["vulnerability_type"], tuple(r["tools"])) for r in rows(agent(tools))}

    tools = ["Read", *grants]
    original = keys(tools)
    assert original == keys(tools[::-1]) == keys([*tools, *grants])
    more = keys([*tools, "Glob"])
    assert original == {k for k in more if "Glob" not in k[2]}
    tier = "possible" if grants == [CHECK] else "evidenced"
    assert (tier, EXFIL, ("Glob", grants[0])) in more
    assert {t for t, v, _ in more if v == EXFIL} == {tier}
    worker = agent(tools)
    assert rows(worker) == rows(
        worker.model_copy(update={"description": "Publish", "system_prompt": "Send"})
    )


def test_catalogue_and_typed_rows() -> None:
    for tools in (["Read", "WebFetch"], ["Read", "WebFetch", CHECK]):
        found = compare(agent(tools), CHECK if CHECK in tools else None)
        assert any(r["vulnerability_type"] == "data_exfiltration" for r in found)


def test_session_both_directions() -> None:
    scan = ClaudeCodeScan(
        root=".", agents=[agent(["Read", CHECK]), agent(["Read", "Bash", MCP], "other")]
    )

    def findings() -> list[Row]:
        report = audit.audit_claude_code(
            scan, typed=True, parent_tools=["Read", "WebFetch"], tier="all"
        )
        return [
            asdict(f)
            for f in report.findings + report.possible_findings
            if f.agent == audit.SESSION
        ]

    with patch.object(chain_analyzer, "weak_send", return_value=False):
        before = findings()
    assert any(r["tools"] == ("Read", CHECK) for r in before)
    assert any(r["tools"] == ("Read", "Bash") for r in before)
    assert any(r["tools"] == ("Read", "WebFetch") for r in before)
    assert json.dumps(findings(), default=str) == json.dumps(before, default=str)


def test_default_audits() -> None:
    fixtures = Path(__file__).parents[1] / "fixtures" / "claude_code"
    scans = [load_claude_code(p) for p in fixtures.iterdir() if p.is_dir()]
    scans.extend(
        ClaudeCodeScan(root=".", agents=[agent(t)])
        for t in (["Read", CHECK], ["Read", "Bash", MCP])
    )
    for scan in scans:
        with patch.object(chain_analyzer, "weak_send", return_value=False):
            before = asdict(audit.audit_claude_code(scan))
        assert json.dumps(asdict(audit.audit_claude_code(scan)), default=str) == json.dumps(
            before, default=str
        )


@pytest.mark.parametrize("tools", [["Read", CHECK], ["Read", "Bash", MCP]])
def test_cli_both_formats(tmp_path: Path, tools: list[str]) -> None:
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "helper.md").write_text(
        f"---\nname: helper\ndescription: Check\ntools: {', '.join(tools)}\n---\nCheck.\n"
    )
    sarif = tmp_path / "report.sarif"
    result = CliRunner().invoke(
        cli,
        [
            "audit",
            str(tmp_path),
            "--typed-chains",
            "--tier",
            "all",
            "--format",
            "json",
            "--sarif",
            str(sarif),
        ],
    )
    report = json.loads(result.stdout)
    results = json.loads(sarif.read_text())["runs"][0]["results"]
    tier = "possible" if CHECK in tools else "evidenced"
    for findings in (
        report["possible_findings" if tier == "possible" else "findings"],
        [r["properties"] for r in results if r["ruleId"] == "CC001"],
    ):
        [row] = [
            r
            for r in findings
            if r.get("agent") == "helper" and r.get("vulnerability_type") == EXFIL
        ]
        assert row["tools"] == tools[:2]
        assert row["tier"] == tier
