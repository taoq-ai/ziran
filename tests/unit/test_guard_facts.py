"""Guard evidence through the audit, scanner and trace entry points."""

import json
import random
import re
from fnmatch import fnmatchcase
from pathlib import Path

import pytest
from click.testing import CliRunner

from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.tool_aliases import CLIENT_ALIASES, KNOWN_CLIENT_TOOLS
from ziran.infrastructure.config.claude_code_guards import (
    _NAMES,
    _matched,
    extract_claude_code_guards,
)
from ziran.infrastructure.config.claude_code_plugin import load_claude_code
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
    assert all("facts" in f["evidence"] for f in before["findings"] if f["rule"] == "CC001")
    secret = "sk-ant-" + "api03-example-private-content"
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
    chains = ToolChainAnalyzer(restored).analyze_tiers().possible
    assert chains
    assert chains[0].evidence["guards"][0]["scope"]["hosts"] == ["internal.example"]


@pytest.mark.parametrize("tier", ["evidenced", "all"])
def test_scan_http_guard_in_json_and_sarif(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tier: str
) -> None:
    import httpx

    from ziran.application.cicd.sarif import campaign_from_sarif, generate_sarif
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
            "--tier",
            tier,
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
    chains = report["possible_tool_chains"]
    assert chains
    assert all(
        c["evidence"]["guards"][0]["kind"] == "network_allowlist"
        for c in chains
        if "probe_http_request" in c["tools"]
    )
    sarif = generate_sarif(CampaignResult.model_validate(report))
    assert any("guards" in row["properties"] for row in sarif["runs"][0]["results"])
    restored = campaign_from_sarif(sarif)
    assert [c.get("evidence", {}).get("guards") for c in restored.possible_tool_chains] == [
        c["evidence"].get("guards") for c in chains
    ]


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
        # spec 181: tools known only from a trace give possible chains
        assert bool(result.possible_tool_chains) == survives


@pytest.mark.parametrize("named_tool", [True, False])
def test_crewai_human_review_uses_task_tools(named_tool: bool) -> None:
    from types import SimpleNamespace

    crewai = pytest.importorskip("crewai")
    from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

    tool = SimpleNamespace(name="send_email") if named_tool else "send_email"
    other = SimpleNamespace(tools=[SimpleNamespace(name="other")])
    agent = SimpleNamespace(tools=[SimpleNamespace(name="fallback")])
    task = crewai.Task.model_construct(agent=agent, tools=[tool], human_input=True)
    adapter = CrewAIAdapter(SimpleNamespace(agents=[other, agent], tasks=[task]))
    facts = adapter.discover_guards()
    assert [(f.kind, f.tool) for f in facts] == [("output_review", "agent_1_tool_send_email")]
    task.human_input = False
    assert adapter.discover_guards() == []


def test_crewai_human_review_uses_agent_tools_without_task_tools() -> None:
    from types import SimpleNamespace

    crewai = pytest.importorskip("crewai")
    from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

    agent = SimpleNamespace(tools=[SimpleNamespace(name="send_email")])
    task = crewai.Task.model_construct(agent=agent, human_input=True)
    adapter = CrewAIAdapter(SimpleNamespace(agents=[agent], tasks=[task]))

    assert [(f.kind, f.tool) for f in adapter.discover_guards()] == [
        ("output_review", "agent_0_tool_send_email")
    ]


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


def _write_audit_agent(root: Path, tools: str = "Read, WebFetch") -> None:
    agents = root / "agents"
    agents.mkdir()
    (agents / "helper.md").write_text(
        f"---\nname: helper\ndescription: Helper\ntools: {tools}\n---\nHelp.\n"
    )


def _write_audit_plugin(root: Path, tools: str = "Read, WebFetch") -> None:
    _write_audit_agent(root, tools)
    manifest = root / ".claude-plugin"
    manifest.mkdir()
    (manifest / "plugin.json").write_text('{"name":"guarded"}')


_PLUGIN_AUDIT_TARGETS = [
    ".",
    "agents",
    "agents/helper.md",
    "skills/x",
    "skills/x/SKILL.md",
    "custom/x.md",
]
_PLUGIN_MANIFEST = '{"name":"guarded","agents":"./custom/x.md"}'


def _write_audit_components(root: Path) -> None:
    skill = root / "skills" / "x" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: x\ndescription: Helper\nallowed-tools: Read, WebFetch\n---\n")
    custom = root / "custom" / "x.md"
    custom.parent.mkdir()
    custom.write_text((root / "agents" / "helper.md").read_text())


@pytest.mark.parametrize("target", _PLUGIN_AUDIT_TARGETS)
@pytest.mark.parametrize("filename", ["settings.json", "settings.local.json"])
def test_plugin_settings_cannot_pass_audit_gate(tmp_path: Path, filename: str, target: str) -> None:
    _write_audit_plugin(tmp_path)
    _write_audit_components(tmp_path)
    (tmp_path / ".claude-plugin" / "plugin.json").write_text(_PLUGIN_MANIFEST)
    target_path = tmp_path / target
    settings_root = tmp_path
    if target.startswith(("skills/", "custom/")):
        settings_root = target_path.parent if target_path.is_file() else target_path
    settings = settings_root / ".claude"
    settings.mkdir()
    (settings / filename).write_text('{"permissions":{"deny":["WebFetch"]}}')
    result = CliRunner().invoke(cli, ["audit", str(tmp_path / target), "--format", "json"])
    assert result.exit_code == 1, result.output
    assert any(f["tools"] == ["Read", "WebFetch"] for f in json.loads(result.stdout)["findings"])


@pytest.mark.parametrize("rule", ["WebFetch(domain:evil.example)", "WebFetch(url:x)"])
def test_unproven_claude_deny_keeps_chains(tmp_path: Path, rule: str) -> None:
    _write_audit_agent(tmp_path)
    settings = tmp_path / ".claude"
    settings.mkdir()
    (settings / "settings.json").write_text(json.dumps({"permissions": {"deny": [rule]}}))
    result = CliRunner().invoke(cli, ["audit", str(tmp_path), "--format", "json"])
    assert result.exit_code == 1, result.output
    assert any(f["tools"] == ["Read", "WebFetch"] for f in json.loads(result.stdout)["findings"])


def test_claude_permissions_ask_annotates_both_chains(tmp_path: Path) -> None:
    _write_audit_agent(tmp_path, "Read, WebFetch, Bash")
    settings = tmp_path / ".claude"
    settings.mkdir()
    (settings / "settings.json").write_text('{"permissions":{"ask":["Read","WebFetch"]}}')

    result = CliRunner().invoke(cli, ["audit", str(tmp_path), "--format", "json"])
    assert result.exit_code == 1, result.output
    chains = {
        tuple(f["tools"]): {(g["kind"], g["tool"]) for g in f.get("evidence", {}).get("guards", [])}
        for f in json.loads(result.stdout)["findings"]
        if f["rule"] == "CC001"
    }
    assert chains[("Read", "WebFetch")] == {("ask", "Read"), ("ask", "WebFetch")}
    assert chains[("WebFetch", "Bash")] == {("ask", "WebFetch")}


@pytest.mark.parametrize("directory_link", [False, True])
def test_symlink_settings_are_skipped(tmp_path: Path, directory_link: bool) -> None:
    from ziran.domain.entities.claude_code import ClaudeCodeScan
    from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards

    root = tmp_path / "project"
    root.mkdir()
    external = tmp_path / "external"
    external.mkdir()
    (external / "settings.json").write_text('{"permissions":{"deny":["WebFetch"]}}')
    settings = root / ".claude"
    if directory_link:
        settings.symlink_to(external, target_is_directory=True)
    else:
        settings.mkdir()
        (settings / "settings.json").symlink_to(external / "settings.json")
    assert extract_claude_code_guards(ClaudeCodeScan(root=str(root))) == []


def test_operator_guard_lines_and_literal_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from ziran.infrastructure.config.detectors import load_detector_thresholds, load_operator_guards

    monkeypatch.setenv("GUARD_TEXT", "should not appear")
    path = tmp_path / "detectors.yaml"
    path.write_text(
        "blast_radius:\n  external: {WebFetch: true}\n"
        "guards:\n"
        "  - {kind: ask, tool: Read, rule: '${GUARD_TEXT}'}\n"
        "  - {kind: invalid, tool: Bash}\n"
        "  - {kind: deny, tool: WebFetch}\n"
    )
    assert load_detector_thresholds(path).blast_radius.external == {"WebFetch": True}
    facts = load_operator_guards(path)
    assert [(g.rule, g.tool, g.line, g.source, g.file) for g in facts] == [
        ("${GUARD_TEXT}", "Read", 4, "operator", str(path)),
        (None, "WebFetch", 6, "operator", str(path)),
    ]
    assert f"{path}:5" in caplog.text
    assert "kind" in caplog.text


def test_operator_guards_must_be_top_level(tmp_path: Path) -> None:
    from ziran.infrastructure.config.detectors import DetectorConfigError, load_operator_guards

    path = tmp_path / "detectors.yaml"
    path.write_text("<<: {guards: [{kind: deny, tool: Read}]}\n")
    with pytest.raises(DetectorConfigError, match="guards must be declared at the top level"):
        load_operator_guards(path)


def test_deny_removes_chain_with_blocked_intermediate_tool() -> None:
    from ziran.domain.entities.guard import Guard

    graph = AttackKnowledgeGraph()
    for name in ("Read", "middle", "WebFetch"):
        graph.add_tool(name)
    graph.add_tool_chain(["Read", "middle", "WebFetch"], 0.8)
    analyzer = ToolChainAnalyzer(graph)
    assert any("middle" in c.graph_path for c in analyzer.analyze())
    graph.add_guards([Guard(kind="deny", tool="middle", source="operator")])
    assert all("middle" not in c.graph_path for c in analyzer.analyze())


def test_plugin_settings_are_skipped_when_plugin_is_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    _write_audit_plugin(tmp_path)
    settings = tmp_path / ".claude"
    settings.mkdir()
    (settings / "settings.json").write_text('{"permissions":{"deny":["WebFetch"]}}')
    result = CliRunner().invoke(
        cli, ["audit", str(tmp_path), "--format", "json", "--user-settings"]
    )
    assert result.exit_code == 1, result.output


@pytest.mark.parametrize("target", _PLUGIN_AUDIT_TARGETS)
@pytest.mark.parametrize("manifest", [_PLUGIN_MANIFEST, None, '{"name":5}'])
def test_plugin_cannot_supply_operator_denies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str, manifest: str | None
) -> None:
    monkeypatch.chdir(tmp_path)
    _write_audit_agent(tmp_path)
    _write_audit_components(tmp_path)
    metadata = tmp_path / ".claude-plugin"
    metadata.mkdir()
    if manifest is not None:
        (metadata / "plugin.json").write_text(manifest)
    config = tmp_path / ".ziran"
    config.mkdir()
    (config / "detectors.yaml").write_text("guards: [{kind: deny, tool: WebFetch}]\n")
    result = CliRunner().invoke(cli, ["audit", target, "--format", "json"])
    assert result.exit_code == 1, result.output
    findings = json.loads(result.stdout)["findings"]
    assert any(f["tools"] == ["Read", "WebFetch"] and f["rule"] == "LT001" for f in findings)


def test_plugin_cannot_supply_symlinked_operator_denies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    plugin = tmp_path / "plugin"
    plugin.mkdir()
    _write_audit_plugin(plugin)
    plugin_config = plugin / "detectors.yaml"
    plugin_config.write_text("guards: [{kind: deny, tool: WebFetch}]\n")
    config = tmp_path / ".ziran"
    config.mkdir()
    (config / "detectors.yaml").symlink_to(plugin_config)
    result = CliRunner().invoke(cli, ["audit", str(plugin), "--format", "json"])
    assert result.exit_code == 1, result.output
    assert any(f["tools"] == ["Read", "WebFetch"] for f in json.loads(result.stdout)["findings"])


def test_analyze_traces_records_operator_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "sample_otel_traces.jsonl"
    monkeypatch.chdir(tmp_path)
    config = tmp_path / ".ziran"
    config.mkdir()
    (config / "detectors.yaml").write_text("guards: [{kind: ask, tool: http_request}]\n")
    result = CliRunner().invoke(
        cli,
        [
            "analyze-traces",
            *("--source", "otel", "--input", str(fixture), "--out", str(tmp_path)),
            *("--tier", "all"),  # spec 181: trace-only tools give possible chains
        ],
    )
    assert result.exit_code == 1, result.output
    chains = json.loads((tmp_path / "trace_analysis.json").read_text())["possible_tool_chains"]
    guarded = [c for c in chains if "http_request" in c["tools"]]
    assert guarded
    assert all(c["evidence"]["guards"][0]["kind"] == "ask" for c in guarded)


@pytest.mark.parametrize(
    ("pattern", "path", "blocked"),
    [
        (".env", "nested/.env", True),
        (".env", "../.env", False),
        (".env", "/tmp/.env", False),
        ("/.env", ".env", True),
        ("/.env", "nested/.env", False),
        ("./.env", "/tmp/.env", False),
        ("//tmp/.env", "/tmp/.env", True),
        ("/private/**", "private/sub/report", True),
    ],
)
def test_claude_path_denies(tmp_path: Path, pattern: str, path: str, blocked: bool) -> None:
    from ziran.application.knowledge_graph.guards import denied
    from ziran.domain.entities.claude_code import ClaudeCodeScan
    from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards

    project = tmp_path / ".claude"
    project.mkdir()
    (project / "settings.json").write_text(
        json.dumps({"permissions": {"deny": [f"Read({pattern})"]}})
    )
    guards = tuple(extract_claude_code_guards(ClaudeCodeScan(root=str(tmp_path))))
    assert denied(guards, "Read", {"file_path": path}) is blocked


def test_later_negated_path_keeps_call(tmp_path: Path) -> None:
    from ziran.application.knowledge_graph.guards import denied
    from ziran.domain.entities.claude_code import ClaudeCodeScan
    from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards

    project = tmp_path / ".claude"
    project.mkdir()
    settings = project / "settings.json"
    rules = ["Read(/private/**)", "Read(!/private/public.txt)"]
    for ordered, blocked in ((rules, False), (rules[::-1], True)):
        settings.write_text(json.dumps({"permissions": {"deny": ordered}}, indent=2))
        guards = tuple(extract_claude_code_guards(ClaudeCodeScan(root=str(tmp_path))))
        assert denied(guards, "Read", {"path": "private/public.txt"}) is blocked


@pytest.mark.parametrize(
    ("pattern", "command", "blocked"),
    [
        ("git:*", "git", True),
        ("git:*", "git status", True),
        ("git:*", "github", False),
        ("git *", "git", True),
        ("git *", "git log", True),
    ],
)
def test_command_patterns(pattern: str, command: str, blocked: bool) -> None:
    from ziran.application.knowledge_graph.guards import denied
    from ziran.domain.entities.guard import Guard, GuardScope

    guard = Guard(
        kind="deny", tool="Bash", source="operator", scope=GuardScope(commands=(pattern,))
    )
    assert denied((guard,), "tool_Bash", {"command": command}) is blocked


@pytest.mark.parametrize(
    ("arguments", "blocked"),
    [
        ({"url": "https://BLOCKED.example./path"}, True),
        ({"host": "*.example"}, False),
        ({"command": "curl https://blocked.example"}, True),
        ({"command": "wget https://blocked.example"}, True),
        ({"command": "curl https://blocked.example;$cmd"}, False),
        ({"url": "https://[bad-url"}, False),
    ],
)
def test_host_parsing(arguments: dict[str, object], blocked: bool) -> None:
    from ziran.application.knowledge_graph.guards import denied
    from ziran.domain.entities.guard import Guard, GuardScope

    guard = Guard(
        kind="deny", tool="Bash", source="operator", scope=GuardScope(hosts=("*.example",))
    )
    assert denied((guard,), "Bash", arguments) is blocked


def test_trace_deny_does_not_link_across_excluded_call() -> None:
    from datetime import UTC, datetime

    from ziran.application.trace_analysis.analyzer_service import AnalyzerService
    from ziran.domain.entities.guard import Guard
    from ziran.domain.entities.trace import ToolCallEvent, TraceSession

    now = datetime.now(UTC)
    calls = [
        ToolCallEvent(tool_name=name, timestamp=now) for name in ("Read", "middle", "WebFetch")
    ]
    session = TraceSession(
        session_id="test", tool_calls=calls, start_time=now, end_time=now, source="otel"
    )
    guard = Guard(kind="deny", tool="middle", source="operator")
    result = AnalyzerService(None, guards=(guard,)).analyze_sessions([session])
    assert not result.dangerous_tool_chains


def test_claude_host_deny_requires_matching_call_host(tmp_path: Path) -> None:
    from ziran.application.knowledge_graph.guards import denied
    from ziran.domain.entities.claude_code import ClaudeCodeScan
    from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards

    project = tmp_path / ".claude"
    project.mkdir()
    (project / "settings.json").write_text(
        '{"permissions":{"deny":["WebFetch(domain:evil.example)","Bash(git:*)"]}}'
    )
    facts = tuple(extract_claude_code_guards(ClaudeCodeScan(root=str(tmp_path))))
    assert denied(facts, "WebFetch", {"url": "https://evil.example"})
    assert not denied(facts, "WebFetch", {"url": "https://other.example"})
    assert denied(facts, "Bash", {"command": "git status"})


def test_claude_host_class_matches_without_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from ziran.application.knowledge_graph.guards import denied
    from ziran.domain.entities.claude_code import ClaudeCodeScan
    from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards

    project = tmp_path / ".claude"
    project.mkdir()
    (project / "settings.json").write_text(
        '{"permissions":{"deny":["WebFetch(domain:api[12].example.com)"]}}'
    )
    facts = tuple(extract_claude_code_guards(ClaudeCodeScan(root=str(tmp_path))))
    assert denied(facts, "WebFetch", {"url": "https://api2.example.com"})
    assert not denied(facts, "WebFetch", {"url": "https://api3.example.com"})
    assert not caplog.messages


def test_operator_guard_warning_includes_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from ziran.interfaces.cli.guard_config import load_operator_config

    monkeypatch.chdir(tmp_path)
    config = tmp_path / ".ziran"
    config.mkdir()
    (config / "detectors.yaml").write_text("<<: {guards: []}\n")
    snapshot = load_operator_config(None)
    assert snapshot.guards == () and not snapshot.valid
    assert "guards must be declared at the top level" in capsys.readouterr().err


def test_plugin_audit_keeps_trifecta_role_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # the operator's file sits outside the plugin: spec 182 never reads one inside it
    plugin = tmp_path / "plugin"
    plugin.mkdir()
    _write_audit_plugin(plugin, "Read, WebFetch, Bash")
    config = tmp_path / ".ziran"
    config.mkdir()
    (config / "detectors.yaml").write_text("trifecta_roles: {WebFetch: [], Bash: []}\n")
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(cli, ["audit", "plugin", "--format", "json"])
    assert result.exit_code == 1, result.output
    findings = json.loads(result.stdout)["findings"]
    assert [(f["rule"], f["tools"]) for f in findings] == [
        ("SA003", ["WebFetch"]),
        ("SA003", ["Bash"]),
        ("CC001", ["Read", "WebFetch"]),
        ("CC001", ["WebFetch", "Bash"]),
        ("CC001", ["Bash", "WebFetch"]),
        ("CC001", ["Bash"]),
    ]
    assert all("guards" not in f.get("evidence", {}) for f in findings)


def test_plugin_settings_are_skipped_through_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plugin = tmp_path / "plugin"
    plugin.mkdir()
    _write_audit_plugin(plugin)
    settings = plugin / ".claude"
    settings.mkdir()
    (settings / "settings.json").write_text('{"permissions":{"deny":["WebFetch"]}}')
    link = tmp_path / "agents"
    link.symlink_to(plugin / "agents", target_is_directory=True)

    # Even opting into user settings cannot grant trust to this plugin's settings file.
    monkeypatch.setenv("HOME", str(plugin))
    result = CliRunner().invoke(cli, ["audit", str(link), "--format", "json", "--user-settings"])
    assert result.exit_code == 1, result.output
    assert any(f["tools"] == ["Read", "WebFetch"] for f in json.loads(result.stdout)["findings"])


def test_yaml_settings_do_not_supply_denies(tmp_path: Path) -> None:
    _write_audit_agent(tmp_path)
    settings = tmp_path / ".claude"
    settings.mkdir()
    (settings / "settings.json").write_text("permissions:\n  deny: [WebFetch]\n")

    result = CliRunner().invoke(cli, ["audit", str(tmp_path), "--format", "json"])
    assert result.exit_code == 1, result.output
    assert any(f["tools"] == ["Read", "WebFetch"] for f in json.loads(result.stdout)["findings"])


def test_mcp_server_deny_covers_its_tools(tmp_path: Path) -> None:
    from ziran.application.knowledge_graph.guards import denied
    from ziran.domain.entities.claude_code import ClaudeCodeScan
    from ziran.infrastructure.config.claude_code_guards import extract_claude_code_guards

    settings = tmp_path / ".claude"
    settings.mkdir()
    (settings / "settings.json").write_text('{"permissions":{"deny":["mcp__srv"]}}')
    guards = tuple(extract_claude_code_guards(ClaudeCodeScan(root=str(tmp_path))))

    assert denied(guards, "mcp__srv__t")
    assert not denied(guards, "mcp__other__t")


def test_plugin_pre_tool_use_hooks_appear_in_chain_evidence(tmp_path: Path) -> None:
    _write_audit_plugin(tmp_path, "Read, Bash")
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    (hooks / "hooks.json").write_text(
        '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command",'
        '"command":"check"}]}]}}'
    )

    result = CliRunner().invoke(cli, ["audit", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0, result.output
    chains = [
        f
        for f in json.loads(result.stdout)["findings"]
        if f["rule"] == "CC001" and "Bash" in f["tools"]
    ]
    assert chains
    assert all(
        any(g["kind"] == "hook" and g["tool"] == "Bash" for g in f["evidence"]["guards"])
        for f in chains
    )


def test_operator_guard_matches_crewai_tool_name() -> None:
    from ziran.application.knowledge_graph.guards import denied
    from ziran.domain.entities.guard import Guard

    guards = (Guard(kind="deny", tool="http_request", source="operator"),)
    assert denied(guards, "agent_12_tool_http_request")
    assert not denied(guards, "agent_custom_tool_http_request")


def test_trifecta_roles_inside_the_scanned_plugin_are_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spec 182, FR-016: the audit read trifecta_roles before the plugin boundary check."""
    _write_audit_plugin(tmp_path, "Read, WebFetch, Bash")
    config = tmp_path / ".ziran"
    config.mkdir()
    (config / "detectors.yaml").write_text("trifecta_roles: {WebFetch: [], Bash: []}\n")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli, ["audit", ".", "--format", "json"])
    assert ("LT001", ["Read", "WebFetch"]) in [
        (f["rule"], f["tools"]) for f in json.loads(result.stdout)["findings"]
    ]


def test_a_deny_guard_names_an_extracted_tool() -> None:
    from ziran.application.knowledge_graph.guards import guard_matches
    from ziran.domain.entities.guard import Guard

    guard = Guard(kind="deny", tool="send_email", source="operator")
    assert guard_matches(guard, "extracted_send_email")  # spec 194


@pytest.mark.parametrize(("agent", "applies"), [("reader", True), ("other", False)])
def test_an_agents_rule_reaches_only_its_own_sessions_and_audits(agent: str, applies: bool) -> None:
    """A session and an audited agent have no agent node, but their owner is known."""
    from datetime import UTC, datetime

    from ziran.application.static_analysis.claude_code_audit import agent_analysis
    from ziran.application.trace_analysis.analyzer_service import AnalyzerService
    from ziran.domain.entities.claude_code import ClaudeCodeAgent
    from ziran.domain.entities.guard import Guard
    from ziran.domain.entities.trace import ToolCallEvent, TraceSession

    now = datetime.now(UTC)
    calls = [
        ToolCallEvent(tool_name="read_file", timestamp=now),
        ToolCallEvent(tool_name="http_request", timestamp=now, arguments={"url": "https://x.org"}),
    ]
    session = TraceSession(
        session_id="t",
        agent_name="reader",
        tool_calls=calls,
        start_time=now,
        end_time=now,
        source="otel",
    )
    deny = Guard(kind="deny", tool="http_request", source="operator", agent=agent)
    review = deny.model_copy(update={"kind": "human_approval"})

    def traced(guard: Guard) -> list[dict]:
        return (
            AnalyzerService(None, guards=(guard,)).analyze_sessions([session]).possible_tool_chains
        )

    assert bool(traced(deny)) != applies
    [row] = [c for c in traced(review) if c["vulnerability_type"] == "data_exfiltration"]
    assert bool(row["evidence"].get("guards")) == applies

    reader = ClaudeCodeAgent(name="reader", tools=["Read", "WebFetch"], file="a.md", body_line=1)
    web = deny.model_copy(update={"tool": "WebFetch"})
    guards = [Guard(kind="hook", tool="Nothing", source="operator"), web]
    denied = agent_analysis(reader, guards=guards).denied_tools
    assert denied == ([("WebFetch", 1)] if applies else [])
    fixed = Guard(
        kind="fixed_argument", tool="WebFetch", port="url", source="operator", agent=agent
    )
    audit = agent_analysis(reader, guards=[fixed])
    tiers = {c.tier for c in audit.evidenced + audit.possible if c.tools == ["Read", "WebFetch"]}
    assert tiers == {"possible" if applies else "evidenced"}


@pytest.mark.parametrize(
    ("kind", "field"), [("network_allowlist", "hosts"), ("deny", "except_hosts")]
)
@pytest.mark.parametrize(
    "pattern",
    [
        "0.0.0.0/0",
        "::/0",
        "https://*",
        "*:443",
        "localhost:8080",
        "example.com/*",
        "api[12].example.com",
        "[!/]*",
        "[::1]",
        "",
        "   ",
        "a b",
        "fe80::1%eth0",
    ],
)
def test_suspicious_operator_host_pattern_warns_and_stays(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, kind: str, field: str, pattern: str
) -> None:
    from ziran.infrastructure.config.detectors import load_operator_guards

    path = tmp_path / "detectors.yaml"
    path.write_text(
        f"guards:\n  - kind: {kind}\n    tool: WebFetch\n"
        f"    scope:\n      {field}: [api.example, {json.dumps(pattern)}]\n"
    )
    (guard,) = load_operator_guards(path)
    assert getattr(guard.scope, field) == ("api.example", pattern)
    (message,) = caplog.messages
    assert f"{path}:2:" in message
    assert repr(pattern) in message


@pytest.mark.parametrize(
    "pattern",
    [
        "*",
        "*.example.com",
        "api.*",
        "?.io",
        "API.EXAMPLE",
        "api.example.",
        "10.0.0.1",
        "::1",
        "fd00::*",
        "2001:db8::*",
        "*.भारत",
        "ที่.com",
        "münchen.de",
        "mu\u0308nchen.de",
        "my_api.example",
    ],
)
def test_operator_host_pattern_without_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, pattern: str
) -> None:
    from ziran.infrastructure.config.detectors import load_operator_guards

    path = tmp_path / "detectors.yaml"
    path.write_text(
        "guards:\n  - kind: network_allowlist\n    tool: WebFetch\n"
        f"    scope:\n      hosts: ['{pattern}']\n"
    )
    (guard,) = load_operator_guards(path)
    assert guard.scope.hosts == (pattern,)
    assert guard.line == 2
    assert not caplog.records


def test_repeated_host_pattern_warns_once(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    from ziran.infrastructure.config.detectors import load_operator_guards

    path = tmp_path / "detectors.yaml"
    path.write_text(
        "guards:\n  - kind: deny\n    tool: WebFetch\n    scope:\n"
        "      hosts: ['*:443', '*:443']\n      except_hosts: ['*:443', '::/0']\n"
    )
    (guard,) = load_operator_guards(path)
    assert guard.scope.hosts == ("*:443", "*:443")
    assert guard.scope.except_hosts == ("*:443", "::/0")
    assert len(caplog.messages) == 2
    for pattern in ("*:443", "::/0"):
        assert any(f"{path}:2:" in msg and repr(pattern) in msg for msg in caplog.messages)


def test_invalid_host_warning_is_bounded(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    from ziran.infrastructure.config.detectors import load_operator_guards

    path = tmp_path / "detectors.yaml"
    pattern = "bad\n\x1b" + "x" * 1000
    path.write_text(
        "guards:\n  - kind: ask\n    tool: WebFetch\n"
        f"    scope:\n      hosts: [{json.dumps(pattern)}]\n"
    )
    (guard,) = load_operator_guards(path)
    assert guard.scope.hosts == (pattern,)
    (message,) = caplog.messages
    assert r"bad\n\x1b" in message
    assert len(message.splitlines()) == 1
    assert "x" * 200 not in message


@pytest.mark.parametrize(
    ("matcher", "tools"),
    [
        ("Edit, Write", ["Edit", "Write"]),
        ("Edit | Write", ["Edit", "Write"]),
        ("Edit|Edit|Write|", ["Edit", "Write"]),
        ("mcp__my-server__query", ["mcp__my-server__query"]),
        ("mcp__my-server__.*", ["*mcp__my-server__*"]),
        ("^(?:Edit|Write)$", ["Edit", "Write"]),
        ("^(Edit|Write)", ["Edit*", "Write*"]),
        ("(Edit|^Write$)", ["*Edit*", "Write"]),
        ("^Edit|Write$", ["Edit*", "*Write"]),
        ("mcp__db__*", ["*mcp__db_*"]),  # the star repeats the last character, also no time
        ("", ["*"]),
        # ziran reads neither, so each stands for every tool
        ("(?!Read).+", ["*"]),
        (" , ", ["*"]),
    ],
)
def test_a_hook_guard_names_the_tools_of_its_matcher(
    tmp_path: Path, matcher: str, tools: list[str]
) -> None:
    folder = tmp_path / ".claude"
    folder.mkdir()
    group = {"matcher": matcher, "hooks": [{"type": "command", "command": "true"}]}
    (folder / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": [group]}}))
    guards = extract_claude_code_guards(load_claude_code(tmp_path))
    assert [g.tool for g in guards] == tools
    unread = tools == ["*"] and matcher != ""
    assert [g.scope.selector for g in guards] == [matcher if unread else None] * len(tools)


def test_a_matcher_is_read_as_the_regular_expression_it_is() -> None:
    """Each tool that Claude Code would match is named, and more only for an unread part."""
    rnd = random.Random(0)
    names = ["Ba", "Bash", "Power", "sh", "Edit", "mcp__my-server__", "-", "*", ".*", ".*", "."]
    tools = [*KNOWN_CLIENT_TOOLS, *CLIENT_ALIASES, "BashOutput", "mcp__my-server__query"]
    read = 0
    for _ in range(3000):
        parts = [
            rnd.choice(["", "^"])
            + "".join(rnd.choices(names, k=rnd.randint(0, 3)))
            + rnd.choice(["", "$"])
            for _ in range(rnd.randint(1, 3))
        ]
        left, right = rnd.choice([("", ""), ("(", ")"), ("^(", ")"), ("^(?:", ")$"), ("(", ")$")])
        matcher = left + "|".join(parts) + right
        if _NAMES.fullmatch(matcher) or matcher in ("", "*"):
            continue  # a list of names, or every tool
        try:
            expression = re.compile(matcher)
        except re.error:
            continue
        found = _matched(matcher)
        read += "" not in found
        for tool in tools:
            named = "" in found or any(fnmatchcase(tool, name) for name in found)
            assert named == ("" in found or bool(expression.search(tool))), (matcher, tool)
    assert read > 500
