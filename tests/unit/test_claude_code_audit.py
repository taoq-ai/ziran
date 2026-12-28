"""Tests for the Claude Code audit use case (spec 038)."""

from __future__ import annotations

import contextlib
import time
from typing import Any

import pytest

from ziran.application.static_analysis.analyzer import StaticFinding
from ziran.application.static_analysis.claude_code_audit import agent_chains, audit_claude_code
from ziran.application.static_analysis.config import (
    CheckDefinition,
    PatternRule,
    StaticAnalysisConfig,
)
from ziran.domain.entities.claude_code import (
    CLAUDE_CODE_BUILTIN_TOOLS,
    ClaudeCodeAgent,
    ClaudeCodeParseIssue,
    ClaudeCodeScan,
)

SECRET = "ziran-fake-secret-0418"


def _agent(
    name: str = "researcher",
    tools: str | None = None,
    *,
    description: str = "",
    system_prompt: str = "",
) -> ClaudeCodeAgent:
    key_lines = {"name": 2, "description": 3}
    if tools is not None:
        key_lines["tools"] = 4
    return ClaudeCodeAgent(
        name=name,
        tools=tools,
        description=description,
        file=f"agents/{name}.md",
        key_lines=key_lines,
        system_prompt=system_prompt,
        body_line=7,
    )


def _scan(
    *agents: ClaudeCodeAgent, issues: list[ClaudeCodeParseIssue] | None = None
) -> ClaudeCodeScan:
    return ClaudeCodeScan(root=".", agents=list(agents), issues=issues or [], files_analyzed=3)


def _rules(findings: list[StaticFinding], rule: str) -> list[StaticFinding]:
    return [f for f in findings if f.check_id == rule]


@pytest.mark.unit
class TestStaticFindingFields:
    def test_defaults(self) -> None:
        f = StaticFinding(check_id="X", message="m", severity="low", file_path="f")
        assert f.agent is None
        assert f.tools == ()

    def test_explicit(self) -> None:
        f = StaticFinding(
            check_id="X", message="m", severity="low", file_path="f", agent="a", tools=("Read",)
        )
        assert f.agent == "a"
        assert f.tools == ("Read",)


@pytest.mark.unit
class TestAgentChains:
    def test_researcher_direct_exfiltration(self) -> None:
        found = agent_chains(_agent(tools="Read, Grep, WebFetch, mcp__slack__send_message"))
        chains = [c for c in found if c.vulnerability_type != "lethal_trifecta"]  # spec 088
        assert sorted(c.tools for c in chains) == sorted(
            [
                ["Read", "WebFetch"],
                ["Read", "mcp__slack__send_message"],
                ["Grep", "WebFetch"],
                ["Grep", "mcp__slack__send_message"],
            ]
        )
        assert all(c.risk_level == "critical" for c in chains)
        assert all(c.vulnerability_type == "data_exfiltration" for c in chains)
        assert all(c.chain_type != "cycle" for c in chains)

    @pytest.mark.parametrize("tools", ["Read, Grep, Glob", "Read"])
    def test_read_only_has_no_chain(self, tools: str) -> None:
        assert agent_chains(_agent(tools=tools)) == []

    def test_bare_bash(self) -> None:
        chains = agent_chains(_agent(tools="Bash"))
        assert len(chains) == 1
        assert chains[0].tools == ["Bash"]
        assert chains[0].vulnerability_type == "unrestricted_execution"
        assert chains[0].risk_level == "high"

    def test_an_inherited_tool_set_is_chained_over_the_built_ins(self) -> None:
        chains = agent_chains(_agent(name="generalist"))  # spec 139 (was none, spec 099)
        assert ["Read", "WebFetch"] in [c.tools for c in chains]

    def test_every_built_in_tool_declared_is_fast(self) -> None:
        start = time.monotonic()
        chains = agent_chains(_agent(name="generalist", tools=", ".join(CLAUDE_CODE_BUILTIN_TOOLS)))
        assert time.monotonic() - start < 1
        tools = [c.tools for c in chains]
        assert ["Bash"] in tools
        read_fetch = next(c for c in chains if c.tools == ["Read", "WebFetch"])
        assert read_fetch.risk_level == "critical"


@pytest.mark.unit
class TestAuditClaudeCode:
    def test_sa007_unrestricted(self) -> None:
        report = audit_claude_code(_scan(_agent(name="generalist")))
        [sa007] = _rules(report.findings, "SA007")
        assert sa007.severity == "high"
        assert sa007.line_number == 1
        assert sa007.agent == "generalist"
        assert sa007.tools == ()
        assert sa007.message == "Agent 'generalist' has no 'tools' key and inherits every tool"
        assert _rules(report.findings, "SA003") == []

    def test_sa003_dangerous_declared_tools(self) -> None:
        report = audit_claude_code(_scan(_agent(tools="Read, WebFetch, mcp__slack__send_message")))
        sa003 = _rules(report.findings, "SA003")
        assert [f.tools for f in sa003] == [("WebFetch",), ("mcp__slack__send_message",)]
        assert all(f.severity == "high" and f.line_number == 4 for f in sa003)
        assert sa003[0].message == "Agent 'researcher' is granted dangerous tool 'WebFetch'"

    def test_sa003_none_for_read_only(self) -> None:
        report = audit_claude_code(_scan(_agent(tools="Read, Grep, Glob")))
        assert report.findings == []

    def test_sa004_wildcards(self) -> None:
        report = audit_claude_code(
            _scan(_agent(tools="Bash(*), mcp__github, mcp__slack__*, Bash(npm test:*)"))
        )
        sa004 = _rules(report.findings, "SA004")
        assert [f.tools for f in sa004] == [("Bash(*)",), ("mcp__github",), ("mcp__slack__*",)]
        assert all(f.severity == "medium" and f.line_number == 4 for f in sa004)
        assert sa004[0].message == "Agent 'researcher' is granted wildcard tool 'Bash(*)'"

    def test_sa001_body_and_description(self) -> None:
        agent = _agent(
            tools="Read",
            description=f'api_key: "{SECRET}"',
            system_prompt=f'Intro line.\napi_key = "{SECRET}"\n',
        )
        sa001 = _rules(audit_claude_code(_scan(agent)).findings, "SA001")
        assert [f.line_number for f in sa001] == [3, 8]
        assert all(f.severity == "critical" and f.agent == "researcher" for f in sa001)
        assert all(SECRET not in f.message for f in sa001)

    def test_sa001_custom_config(self) -> None:
        agent = _agent(tools="Read", system_prompt="ziran-custom-marker here")
        assert _rules(audit_claude_code(_scan(agent)).findings, "SA001") == []
        config = StaticAnalysisConfig.default().model_copy(
            update={
                "secret_checks": [
                    CheckDefinition(
                        check_id="SA001",
                        message="custom",
                        severity="critical",
                        patterns=[PatternRule(pattern="ziran-custom-marker")],
                    )
                ]
            }
        )
        [f] = _rules(audit_claude_code(_scan(agent), config).findings, "SA001")
        assert f.line_number == 7
        assert f.message == "custom"

    def test_cc001_mirrors_chains(self) -> None:
        agent = _agent(tools="Read, Grep, WebFetch, mcp__slack__send_message")
        cc001 = _rules(audit_claude_code(_scan(agent)).findings, "CC001")
        chains = agent_chains(agent)
        assert [(f.severity, f.tools) for f in cc001] == [
            (c.risk_level, tuple(c.tools))
            for c in chains
            if c.vulnerability_type != "lethal_trifecta"  # LT001, spec 088
        ]
        assert all(f.line_number == 4 and f.agent == "researcher" for f in cc001)
        assert "Agent 'researcher': data_exfiltration via Read -> WebFetch" in {
            f.message for f in cc001
        }
        assert len({(f.agent, f.tools) for f in cc001}) == len(cc001)

    def test_cc000_and_order(self) -> None:
        issue = ClaudeCodeParseIssue(file="agents/b.md", line=3, message="m")
        agent = _agent(name="generalist", system_prompt=f'api_key = "{SECRET}"', description="")
        report = audit_claude_code(_scan(agent, issues=[issue]))
        assert report.files_analyzed == 3
        first = report.findings[0]
        assert (first.check_id, first.severity, first.file_path, first.line_number) == (
            "CC000",
            "high",
            "agents/b.md",
            3,
        )
        assert first.agent is None
        assert first.message == "m"
        order = [f.check_id for f in report.findings]
        assert order[:3] == ["CC000", "SA001", "SA007"]  # then the built-ins' chains (spec 139)
        assert set(order[3:]) == {"CC001", "LT001"}


def _audit_project(tmp_path: Any, tools: str, settings: dict[str, Any]) -> Any:
    import json

    (tmp_path / "agents").mkdir()
    (tmp_path / "agents" / "helper.md").write_text(
        f"---\nname: helper\ndescription: Helper\ntools: {tools}\n---\nHelp.\n"
    )
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(settings))
    return tmp_path


@pytest.fixture
def no_process_or_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket
    import subprocess

    def boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("the audit replay started a process or opened a socket")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)


def _audit_json(root: Any) -> dict[str, Any]:
    import json

    from click.testing import CliRunner

    from ziran.interfaces.cli.main import cli

    result = CliRunner().invoke(cli, ["audit", str(root), "--format", "json"])
    assert result.exit_code in (0, 1), result.output
    return dict(json.loads(result.stdout))


def _replays(doc: dict[str, Any]) -> dict[tuple[str, ...], dict[str, Any]]:
    rows = doc["findings"] + doc["possible_findings"]
    return {tuple(r["tools"]): r["replay"] for r in rows if r["rule"] == "CC001" and "replay" in r}


@pytest.mark.unit
@pytest.mark.usefixtures("no_process_or_socket")
class TestAuditReplay:
    """Spec 184, User Story 2: guard evaluation in ``ziran audit``."""

    def test_sandbox_allowlist_without_the_reserved_host_blocks(self, tmp_path: Any) -> None:
        settings = {"sandbox": {"enabled": True, "network": {"allowedDomains": ["ok.example"]}}}
        replay = _replays(_audit_json(_audit_project(tmp_path, "WebFetch, Bash", settings)))
        out = replay[("WebFetch", "Bash")]
        assert (out["status"], out["mode"], out["binding"]) == (
            "blocked",
            "guard_evaluation",
            {"destination": "command"},
        )

    def test_deny_for_every_host_blocks_hard(self, tmp_path: Any) -> None:
        settings = {"permissions": {"deny": ["WebFetch(domain:*)"]}}
        doc = _audit_json(_audit_project(tmp_path, "Read, WebFetch", settings))
        out = _replays(doc)[("Read", "WebFetch")]
        assert (out["status"], out["guard_index"], out["guard_kind"], out["strength"]) == (
            "blocked",
            0,
            "deny",
            "hard",
        )
        assert "rule" not in json_text(out) and "domain:*" not in json_text(out)

    def test_unscoped_deny_lists_the_tool_and_restores_nothing(
        self, tmp_path: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # the ask on another tool is not what removed WebFetch
        settings = {"permissions": {"deny": ["WebFetch"], "ask": ["Read"]}}
        root = _audit_project(tmp_path, "Read, WebFetch", settings)
        doc = _audit_json(root)
        assert not [r for r in doc["findings"] if r["rule"] == "CC001"]
        assert doc["denied_tools"] == [
            {"agent": "helper", "tool": "WebFetch", "guard_index": 0, "guard_kind": "deny"}
        ]
        from ziran.application.cicd.sarif import generate_audit_sarif
        from ziran.application.static_analysis.claude_code_audit import audit_claude_code
        from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards
        from ziran.infrastructure.config.claude_code_plugin import load_claude_code
        from ziran.interfaces.cli.main import _display_audit_report

        scan = load_claude_code(root)
        report = audit_claude_code(scan, guards=extract_claude_code_guards(scan))
        assert report.denied_tools == doc["denied_tools"]
        sarif = generate_audit_sarif(report.findings, report.chain_analysis, report.denied_tools)
        assert sarif["runs"][0]["properties"]["denied_tools"] == doc["denied_tools"]
        with contextlib.suppress(SystemExit):
            _display_audit_report(report)
        assert "Denied tools: helper WebFetch (deny #0)" in capsys.readouterr().out

    def test_command_scoped_deny_is_unrestricted(self, tmp_path: Any) -> None:
        settings = {"permissions": {"deny": ["Bash(curl:*)"]}}
        doc = _audit_json(_audit_project(tmp_path, "WebFetch, Bash", settings))
        out = _replays(doc)[("WebFetch", "Bash")]
        assert (out["status"], out["guards_matched_binding"]) == ("unrestricted", [0])
        tiers = {tuple(r["tools"]): r["tier"] for r in doc["findings"] if r["rule"] == "CC001"}
        assert tiers[("WebFetch", "Bash")] == "evidenced"


def json_text(value: Any) -> str:
    import json

    return json.dumps(value)


@pytest.mark.unit
class TestAuditExploitPrior:
    """Spec 183, US4: audit chain findings carry a prior and the unconfirmed label."""

    def _report(self, tmp_path: Any, artifact: Any = None) -> Any:
        from ziran.infrastructure.config.claude_code_plugin import load_claude_code

        root = _audit_project(tmp_path, "Read, WebFetch, Bash", {})
        return audit_claude_code(load_claude_code(root), exploit_prior=artifact)

    def test_chain_findings_of_both_tiers_have_a_prior_others_none(self, tmp_path: Any) -> None:
        report = self._report(tmp_path)
        rows = report.findings + report.possible_findings
        chains = [f for f in rows if f.vulnerability_type]
        assert {f.check_id for f in chains} >= {"CC001", "LT001"}
        assert all(f.exploit_prior is not None and f.unconfirmed for f in chains)
        assert all(f.exploit_prior.fallback == "no_artifact" for f in chains)
        others = [f for f in rows if not f.vulnerability_type]
        assert others and all(f.exploit_prior is None and not f.unconfirmed for f in others)

    def test_an_informed_artifact_reaches_the_audit(self, tmp_path: Any) -> None:
        from tests.unit.application.test_exploit_prior import _artifact
        from ziran.application.agent_scanner.exploit_prior import PriorArtifact

        data = _artifact()
        data["vocabulary"] = {}  # every value supported
        data["end_to_end"]["calibration"]["enabled_frameworks"] = {
            "claude_code": {"families": 24, "delta_ci": [-0.03, -0.01]}
        }
        data["protocol"]["knowledge"] = "names"
        report = self._report(tmp_path, PriorArtifact.model_validate(data))
        chains = [f for f in report.findings + report.possible_findings if f.vulnerability_type]
        assert chains and all(f.exploit_prior.informed for f in chains)

    def test_a_python_regex_finding_has_no_prior(self, tmp_path: Any) -> None:
        from ziran.application.static_analysis.analyzer import StaticAnalyzer

        path = tmp_path / "agent.py"
        path.write_text('API_KEY = "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD"\n')
        findings = StaticAnalyzer().analyze_file(path)
        assert findings and all(f.exploit_prior is None and not f.unconfirmed for f in findings)

    def test_audit_sarif_carries_the_prior_and_keeps_the_rule_ids(self, tmp_path: Any) -> None:
        from ziran.application.cicd.sarif import generate_audit_sarif

        report = self._report(tmp_path)
        doc = generate_audit_sarif(report.findings + report.possible_findings)
        rows = doc["runs"][0]["results"]
        chains = [r for r in rows if "vulnerability_type" in r.get("properties", {})]
        assert {r["ruleId"] for r in chains} <= {"CC001", "LT001", "LT002"}
        assert chains and all(r["properties"]["unconfirmed"] is True for r in chains)
        assert all(r["properties"]["exploit_prior"]["fallback"] for r in chains)
        plain = [r for r in rows if "vulnerability_type" not in r.get("properties", {})]
        assert all("exploit_prior" not in r.get("properties", {}) for r in plain)
