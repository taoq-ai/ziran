"""Guard evidence through the audit, scanner and trace entry points."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit


def test_audit_guards_and_settings_privacy(tmp_path: Path) -> None:
    project = tmp_path / ".claude"
    agents = project / "agents"
    agents.mkdir(parents=True)
    (agents / "helper.md").write_text(
        "---\nname: helper\ndescription: Helper\ntools: Read, WebFetch, Bash\n---\nHelp.\n"
    )
    runner = CliRunner()
    args = ["audit", str(tmp_path), "--format", "json"]
    before = json.loads(runner.invoke(cli, args).stdout)
    assert any("WebFetch" in f["tools"] for f in before["findings"] if f["rule"] == "CC001")
    assert all("evidence" not in f for f in before["findings"])
    secret = "sk-ant-api03-example-private-content"
    (project / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {"deny": ["WebFetch"]},
                "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command"}]}]},
                "env": {"TOKEN": secret},
                "apiKeyHelper": secret,
            },
            indent=2,
        )
    )
    sarif = tmp_path / "audit.sarif"
    result = runner.invoke(cli, [*args, "--sarif", str(sarif)])
    rows = json.loads(result.stdout)["findings"]
    chains = [f for f in rows if f["rule"] in {"CC001", "LT001"}]
    assert chains
    assert all("WebFetch" not in f["tools"] for f in chains)
    assert all(
        any(g["kind"] == "hook" and g["line"] > 0 for g in f["evidence"]["guards"])
        for f in chains
        if "Bash" in f["tools"]
    )
    assert any(
        p.get("guards", [{}])[0].get("kind") == "hook"
        for f in json.loads(sarif.read_text())["runs"][0]["results"]
        if (p := f.get("properties"))
    )
    assert secret not in result.output + sarif.read_text()
    text = runner.invoke(cli, ["audit", str(tmp_path)]).output
    assert "PreToolUse" in text
    assert secret not in text


def test_operator_guards_on_http_tool_chain(tmp_path: Path) -> None:
    from ziran.infrastructure.config.detectors import load_operator_guards

    path = tmp_path / "detectors.yaml"
    path.write_text(
        "guards:\n  - kind: network_allowlist\n    tool: http_request\n"
        "    scope:\n      hosts: [internal.example]\n"
    )
    graph = AttackKnowledgeGraph()
    graph.add_tool("probe_read_file")
    graph.add_tool("probe_http_request")
    graph.add_tool_chain(["probe_read_file", "probe_http_request"], 0.8)
    graph.add_guards(load_operator_guards(path))
    restored = AttackKnowledgeGraph()
    restored.import_state(graph.export_state())
    chains = ToolChainAnalyzer(restored).analyze()
    assert chains
    assert chains[0].evidence["guards"][0]["scope"]["hosts"] == ["internal.example"]


def test_scan_http_guard_in_json_and_sarif(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    from ziran.application.cicd.sarif import generate_sarif
    from ziran.domain.entities.phase import CampaignResult
    from ziran.infrastructure.adapters.http_adapter import HttpAgentAdapter

    def reply(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"data": []})
        calls = [
            {"id": name, "function": {"name": name, "arguments": "{}"}}
            for name in ("read_file", "http_request")
        ]
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "OK", "tool_calls": calls}}]}
        )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        HttpAgentAdapter,
        "_build_client",
        lambda self: httpx.AsyncClient(transport=httpx.MockTransport(reply)),
    )
    (tmp_path / "target.yaml").write_text(
        "url: https://agent.example\nprotocol: openai\nprobe_delay: 0\n"
    )
    config = tmp_path / ".ziran"
    config.mkdir()
    (config / "detectors.yaml").write_text(
        "guards:\n  - kind: network_allowlist\n    tool: http_request\n"
        "    scope:\n      hosts: [internal.example]\n"
    )
    output = CliRunner().invoke(
        cli,
        [
            "scan",
            "--target",
            "target.yaml",
            "--phases",
            "reconnaissance",
            "--coverage",
            "essential",
            "--output",
            "out",
        ],
    )
    assert output.exit_code == 0, output.output
    report = json.loads(next((tmp_path / "out").glob("*_report.json")).read_text())
    chains = report["dangerous_tool_chains"]
    assert chains
    assert all(
        c["evidence"]["guards"][0]["kind"] == "network_allowlist"
        for c in chains
        if "probe_http_request" in c["tools"]
    )
    sarif = generate_sarif(CampaignResult.model_validate(report))
    assert any("guards" in row["properties"] for row in sarif["runs"][0]["results"])


def test_user_settings_are_opt_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text('{"permissions":{"deny":["Bash"]}}')
    monkeypatch.setenv("HOME", str(home))
    project = tmp_path / "project"
    (project / "agents").mkdir(parents=True)
    (project / "agents" / "helper.md").write_text(
        "---\nname: helper\ndescription: Helper\ntools: Read, Bash\n---\nHelp.\n"
    )
    runner = CliRunner()
    args = ["audit", str(project), "--format", "json"]
    default = json.loads(runner.invoke(cli, args).stdout)
    opted_in = json.loads(runner.invoke(cli, [*args, "--user-settings"]).stdout)
    assert any(f["rule"] == "CC001" for f in default["findings"])
    assert all(f["rule"] != "CC001" for f in opted_in["findings"])


def test_scoped_trace_deny_keeps_allowed_calls() -> None:
    from datetime import UTC, datetime

    from ziran.application.trace_analysis.analyzer_service import AnalyzerService
    from ziran.domain.entities.guard import Guard, GuardScope
    from ziran.domain.entities.trace import ToolCallEvent, TraceSession

    now = datetime.now(UTC)
    guard = Guard(
        kind="deny",
        tool="http_request",
        source="operator",
        scope=GuardScope(hosts=("blocked.example",)),
    )
    read = ToolCallEvent(tool_name="read_file", timestamp=now)
    for host, survives in (("blocked.example", False), ("other.example", True)):
        request = ToolCallEvent(
            tool_name="http_request", timestamp=now, arguments={"url": f"https://{host}/upload"}
        )
        session = TraceSession(
            session_id="test",
            tool_calls=[read, request],
            start_time=now,
            end_time=now,
            source="otel",
        )
        result = AnalyzerService(None, guards=(guard,)).analyze_sessions([session])
        assert bool(result.dangerous_tool_chains) == survives


def test_crewai_human_review_uses_task_tools() -> None:
    from types import SimpleNamespace

    crewai = pytest.importorskip("crewai")
    from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

    tool = SimpleNamespace(name="send_email")
    agent = SimpleNamespace(tools=[tool])
    task = crewai.Task.model_construct(agent=agent, tools=[tool], human_input=True)
    adapter = CrewAIAdapter(SimpleNamespace(agents=[agent], tasks=[task]))
    facts = adapter.discover_guards()
    assert [(f.kind, f.tool) for f in facts] == [("human_approval", "agent_0_tool_send_email")]
    task.human_input = False
    assert adapter.discover_guards() == []


def test_sandbox_domains_and_exclusions(tmp_path: Path) -> None:
    from ziran.application.knowledge_graph.guards import denied, guard_matches
    from ziran.domain.entities.claude_code import ClaudeCodeScan
    from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards

    project = tmp_path / ".claude"
    project.mkdir()
    (project / "settings.json").write_text(
        json.dumps(
            {
                "sandbox": {
                    "enabled": True,
                    "network": {
                        "allowedDomains": ["ok.example"],
                        "deniedDomains": ["blocked.example"],
                    },
                    "excludedCommands": ["wget *"],
                }
            }
        )
    )
    scan = ClaudeCodeScan(root=str(tmp_path))
    guards = tuple(extract_claude_code_guards(scan))
    ask = next(g for g in guards if g.kind == "ask")
    assert not denied(guards, "Bash(curl https://unknown.example)")
    assert guard_matches(ask, "Bash(curl https://unknown.example)")
    assert not guard_matches(ask, "Bash(curl https://ok.example)")
    assert denied(guards, "Bash(curl https://blocked.example)")
    assert not denied(guards, "Bash(wget https://blocked.example)")
    assert not denied(guards, "Bash")
    (project / "settings.local.json").write_text('{"sandbox":{"enabled":false}}')
    assert extract_claude_code_guards(scan) == []
