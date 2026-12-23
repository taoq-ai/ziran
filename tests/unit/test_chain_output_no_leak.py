import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from tests.unit.test_role_typing_code_tools import analyze
from ziran.interfaces.cli.guard_config import OperatorConfig
from ziran.interfaces.cli.main import cli

pytestmark = pytest.mark.unit


def test_new_fields(tmp_path):
    sentinel = "PRIVATE_SENTINEL"
    assert sentinel not in str(analyze("python_repl", description=sentinel)[0].evidence)
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "a.md").write_text(f"---\nname: helper\ndescription: {sentinel}\n---\nReview.\n")
    (agents.parent / "settings.json").write_text(json.dumps({"env": {"KEY": sentinel}}))
    sarif = tmp_path / "a.sarif"
    baseline = tmp_path / "b.json"
    runner = CliRunner()
    args = ["audit", str(tmp_path)]
    result = runner.invoke(cli, [*args, "--tier", "all", "--format", "json", "--sarif", str(sarif)])
    row = json.loads(result.stdout)["possible_findings"][0]
    assert row["rule"] == "CC001" and row["tier"] == "possible"
    text = runner.invoke(cli, args).stdout
    assert text.index("SA007") < text.index("unknown:")
    assert (
        runner.invoke(cli, [*args, "--tier", "all", "--write-baseline", str(baseline)]).exit_code
        == 0
    )
    assert sentinel not in result.stdout + sarif.read_text() + text + baseline.read_text()


@pytest.mark.parametrize("cmd", ["audit", "scan", "ci", "analyze-traces"])
def test_tier_option(cmd):
    assert "--tier" in CliRunner().invoke(cli, [cmd, "--help"]).output


@pytest.mark.parametrize(("tier", "exit_code"), [("evidenced", 0), ("all", 1)])
def test_exit_matrix(tmp_path, monkeypatch, tier, exit_code):
    from datetime import UTC, datetime
    from unittest.mock import AsyncMock

    from tests.unit.test_chain_tiers import limited_allowlist
    from ziran.application.trace_analysis.analyzer_service import AnalyzerService
    from ziran.domain.entities.trace import ToolCallEvent, TraceSession
    from ziran.interfaces.cli import analyze_traces as traces

    runner = CliRunner()
    args = ["--tier", tier]
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "a.md").write_text("---\nname: reader\ntools: Read, WebFetch\n---\nRead.\n")
    guards = (limited_allowlist("WebFetch"),)
    monkeypatch.setattr(
        "ziran.infrastructure.config.claude_code_guards.extract_claude_code_guards",
        lambda *a, **kw: list(guards),
    )
    audit = runner.invoke(cli, ["audit", str(tmp_path), "--format", "json", *args])
    assert audit.exit_code == exit_code, audit.output
    text = runner.invoke(cli, ["audit", str(tmp_path), "--severity", "high", *args])
    assert text.exit_code == exit_code, text.output
    assert json.loads(audit.stdout)["possible_findings"]
    now = datetime.now(UTC)
    session = TraceSession(
        session_id="s",
        agent_name="reader",
        source="otel",
        start_time=now,
        end_time=now,
        tool_calls=[ToolCallEvent(tool_name=n, timestamp=now) for n in ["Read", "WebFetch"]],
    )
    service = AnalyzerService(AsyncMock(), guards=guards)
    report = service.analyze_sessions([session])
    assert not report.success and not report.critical_paths and not report.critical_chain_count
    assert not report.dangerous_tool_chains and report.possible_tool_chains
    assert report.tool_inventories[0].reason_code == "trace"
    assert all(
        c["vulnerability_type"] != "incomplete_inventory" for c in report.possible_tool_chains
    )
    path = tmp_path / "trace.json"
    path.write_text(report.model_dump_json())
    assert runner.invoke(cli, ["ci", str(path), *args]).exit_code == exit_code
    ingestor = AsyncMock(reading=None)
    ingestor.ingest.return_value = [session]
    ingestor.save_cursor = lambda: None
    monkeypatch.setattr(traces, "_build_ingestor", lambda _: ingestor)
    monkeypatch.setattr(
        "ziran.interfaces.cli.guard_config.load_operator_config",
        lambda _root: OperatorConfig(guards=tuple(guards)),
    )
    run = runner.invoke(
        cli,
        ["analyze-traces", "--source", "otel", "--input", str(path), "--out", str(tmp_path), *args],
    )
    assert run.exit_code == exit_code, run.output
    import asyncio

    dispatch = AsyncMock()
    monkeypatch.setattr("ziran.application.trace_analysis.analyzer_service.dispatch", dispatch)
    asyncio.run(service.emit_session_findings([session], [], tier=tier))
    assert bool(dispatch.call_args.args[0]) == bool(exit_code)


@pytest.mark.parametrize("tier", ["evidenced", "all"])
def test_high_only_audit_exits(tmp_path: Path, tier: str) -> None:
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "a.md").write_text("---\nname: reader\ntools: Bash, Read\n---\nRead.\n")
    # a listed session set: an unlisted one adds possible session chains under --tier all (#663)
    (tmp_path / ".claude" / "settings.json").write_text('{"permissions": {"allow": ["Glob"]}}')
    args = ["audit", str(tmp_path), "--tier", tier, "--severity", "high"]
    runner = CliRunner()
    report = runner.invoke(cli, [*args, "--format", "json"])
    assert report.exit_code == 1, report.output
    assert {row["severity"] for row in json.loads(report.stdout)["findings"]} == {"high"}
    text = runner.invoke(cli, [*args, "--format", "text"])
    assert text.exit_code == 0, text.output


def test_possible_reports(tmp_path):
    from tests.unit.test_cicd_suppressions import _campaign
    from ziran.application.cicd.sarif import generate_sarif
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.capability import AgentCapability
    from ziran.interfaces.cli.html_report import build_html_report
    from ziran.interfaces.cli.reports import ReportGenerator

    marker = "PRIVATE_SCHEMA_DEFAULT"
    g = AttackKnowledgeGraph()
    g.add_tool("read_file")
    g.add_capability(
        "python_repl",
        AgentCapability(
            name="python_repl",
            id="python_repl",
            type="tool",
            description=marker,
            parameters={"properties": {"code": {"type": "string", "default": marker}}},
        ),
    )
    before = g.export_state()
    analysis = ToolChainAnalyzer(g, typed=True).analyze_tiers()
    assert before == g.export_state()
    r = _campaign()
    r.possible_tool_chains = [analysis.possible[0].model_dump(mode="json")] * 11 + [
        dict(
            tools=["unknown:a:probe"],
            tier="possible",
            vulnerability_type="incomplete_inventory",
            risk_level="medium",
        )
    ]
    for page in [
        ReportGenerator(tmp_path)._format_markdown(r),
        build_html_report(r.model_dump(), {"nodes": [], "edges": []}),
    ]:
        assert "Possible chains (not counted by the gate)" in page
        assert "unknown:a:probe" in page and "2 omitted" in page
        assert marker not in page
    assert marker not in r.model_dump_json() + json.dumps(generate_sarif(r))


@pytest.mark.parametrize(
    ("tier", "severity", "code"),
    [("all", "medium", 1), ("evidenced", "medium", 0), ("all", "high", 0), ("all", None, 0)],
)
def test_medium_gap_threshold(tmp_path, monkeypatch, tier, severity, code):
    from ziran.application.static_analysis.analyzer import AnalysisReport, StaticFinding

    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "a.md").write_text("---\nname: reader\ntools: Read\n---\nRead.\n")
    # Isolate the gap from SA007 and the inherited built-in findings.
    report = AnalysisReport(
        possible_findings=[
            StaticFinding(
                check_id="CC001",
                message="missing tools",
                severity="medium",
                file_path="a.md",
                tier="possible",
                vulnerability_type="incomplete_inventory",
                agent="reader",
                tools=("unknown:reader:inherited",),
            )
        ]
    )
    monkeypatch.setattr(
        "ziran.application.static_analysis.claude_code_audit.audit_claude_code",
        lambda *a, **kw: report,
    )
    args = ["audit", str(tmp_path), "--tier", tier]
    if severity:
        args += ["--severity", severity]
    for fmt in ["json", "text"]:
        run = CliRunner().invoke(cli, [*args, "--format", fmt])
        assert run.exit_code == (code if fmt == "json" else 0), run.output


def test_baseline_cli(tmp_path):
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "a.md").write_text("---\nname: reader\n---\nRead.\n")
    runner = CliRunner()
    args = ["audit", str(tmp_path), "--format", "json"]
    for version, tier in [(1, "evidenced"), (2, "all")]:
        path = tmp_path / f"baseline{version}.json"
        assert (
            runner.invoke(cli, [*args, "--write-baseline", str(path), "--tier", tier]).exit_code
            == 0
        )
        assert json.loads(path.read_text())["version"] == version
        for now in ["evidenced", "all"]:
            run = runner.invoke(cli, [*args, "--baseline", str(path), "--tier", now])
            assert run.exit_code == int(version == 1 and now == "all"), run.output


def test_label_fields_hold_no_value_and_hosts_only_by_reference() -> None:
    """Spec 182, T021: no field spec 182 adds holds a description, a schema default, an
    argument value or a host; a host principal is ``host#<i>``."""
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.capability import AgentCapability, CapabilityType
    from ziran.domain.entities.guard import Guard, GuardScope
    from ziran.domain.entities.tool_inventory import ToolInventory, ToolRecord

    secret = "PRIVATE_SENTINEL"
    host = "sentinel-host.example"
    schema = {"type": "object", "properties": {"url": {"type": "string", "default": secret}}}
    graph = AttackKnowledgeGraph()
    for name in ("read_file", "http_request", "WebFetch"):
        graph.add_capability(
            name,
            AgentCapability(
                id=name, name=name, type=CapabilityType.TOOL, description=secret, parameters=schema
            ),
        )
    graph.add_co_resident_tools(["read_file", "http_request", "WebFetch"])
    record = ToolRecord(source="adapter", authority="host", description=secret, input_schema=schema)
    graph.tool_inventories = (
        ToolInventory.from_records(
            "x", dict.fromkeys(["read_file", "http_request", "WebFetch"], record), "complete", "x"
        ),
    )
    graph.add_guards(
        [
            Guard(
                kind="network_allowlist",
                tool="http_request",
                scope=GuardScope(hosts=(host,)),
                source="operator",
            )
        ]
    )
    result = ToolChainAnalyzer(graph, typed=True).analyze_tiers(include_cycles=False)
    new = ("policy", "source", "destination", "trigger", "assumptions", "tier_incomplete")
    found = [c for c in result.evidenced + result.possible if c.evidence.get("policy")]
    assert found
    for chain in found:
        added = {k: chain.evidence[k] for k in new if k in chain.evidence}
        added["labels"] = [hop.get("label") for hop in chain.evidence["flow"]]
        text = json.dumps(added)
        assert secret not in text and host not in text
    allowlisted = [
        c for c in found if c.evidence.get("destination", {}).get("kind") == "allowlisted"
    ]
    assert allowlisted
    assert all(
        c.evidence["destination"]["audience"]["principals"] == ["host#0"] for c in allowlisted
    )
    assert secret not in json.dumps(result.assumptions)


def test_labelled_paths_in_every_format_hold_no_value_and_escape_names(monkeypatch) -> None:
    """Spec 182, T021 and T023: the labelled path and the assumption block reach the text,
    Markdown and HTML reports and the graph export; none holds a description, a schema
    default, an argument value, a host or a rule text, and a name with markup is escaped."""
    from rich.console import Console

    from tests.unit.test_cicd_suppressions import _campaign
    from ziran.application.cicd.sarif import generate_sarif
    from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
    from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
    from ziran.domain.entities.capability import (
        AgentCapability,
        BlastRadiusConfig,
        CapabilityType,
        DataTag,
    )
    from ziran.domain.entities.guard import Guard, GuardScope
    from ziran.interfaces.cli import main
    from ziran.interfaces.cli.html_report import build_html_report
    from ziran.interfaces.cli.reports import ReportGenerator

    secret, host, rule = "PRIVATE_SENTINEL", "sentinel-host.example", "RULE_SENTINEL"
    marker = "SCHEMA_ONLY_SENTINEL"
    source = "crm<b>x</b>"
    schemas = {
        source: {"type": "object", "properties": {"id": {"type": "string", "default": secret}}},
        "http_request": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "default": secret},
                "body": {
                    "type": "string",
                    "examples": [marker],
                    "description": f"https://{marker}",
                },
            },
        },
        "crm_update": {"type": "object", "properties": {"note": {"type": "string"}}},
    }
    graph = AttackKnowledgeGraph()
    for name, schema in schemas.items():
        graph.add_capability(
            name,
            AgentCapability(
                id=name, name=name, type=CapabilityType.TOOL, description=secret, parameters=schema
            ),
        )
    graph.add_co_resident_tools(list(schemas))
    graph.blast_radius_config = BlastRadiusConfig(
        tags={source: DataTag(data_class="pii", owner=secret)}, external={"crm_update": False}
    )
    graph.add_guards(
        [
            Guard(
                kind="network_allowlist",
                tool="http_request",
                scope=GuardScope(hosts=(host,)),
                source="operator",
                rule=rule,
            )
        ]
    )
    analysis = ToolChainAnalyzer(graph, typed=True).analyze_tiers(include_cycles=False)
    assert analysis.assumptions
    result = _campaign()
    result.dangerous_tool_chains = [c.model_dump(mode="json") for c in analysis.evidenced]
    result.possible_tool_chains = [c.model_dump(mode="json") for c in analysis.possible]
    result.chain_assumptions = analysis.assumptions
    chains = result.dangerous_tool_chains + result.possible_tool_chains
    assert any(c["evidence"].get("flow_version") == 2 for c in chains)

    markdown = ReportGenerator(Path("."))._format_markdown(result)
    page = build_html_report(result.model_dump(), {"nodes": [], "edges": []})
    console = Console(record=True, width=400)
    monkeypatch.setattr(main, "console", console)
    main._display_results(result, tier="all")
    text = console.export_text()
    state = json.loads(json.dumps(graph.export_state(), default=str))
    # ADR 0005: scan JSON keeps the declaration, what people read never quotes it
    assert marker in str(state)
    for report in (markdown, page, text, generate_sarif(result)):
        assert marker not in str(report)
    for node in state["nodes"]:  # a capability's own record is the legacy projection (FR-017)
        if node.get("node_type") == "capability":
            node.pop("data")
    state.pop("guards")  # the operator's guard records, as on develop
    export = json.dumps(state, default=str)

    for out in (markdown, page, text):
        assert "Flow paths" in out and "Chain assumptions" in out
        assert "readers tenant, user" in out and "host#0" in out
        assert "internal_destination: crm_update" in out
    assert "crm<b>x</b>" not in page and "crm&lt;b&gt;x&lt;/b&gt;" in page
    assert "`crm<b>x</b>" in markdown  # inside a code span, where markup is inert
    new = ("policy", "destination", "assumptions", "witness", "tier_incomplete")
    sarif = json.dumps(  # SARIF guard records are the legacy projection (FR-017)
        [
            {k: r.get("properties", {}).get(k) for k in new}
            for r in generate_sarif(result)["runs"][0]["results"]
        ]
    )
    for out in (markdown, page, text, export, sarif):
        assert secret not in out
        assert rule not in out
    for out in (markdown, page, text):
        assert host not in out


def _flow_chain(tool: str, strength: str = "evidenced") -> dict:
    label = {
        "integrity": "trusted",
        "integrity_strength": strength,
        "readers": {"scope": "anyone"},
        "readers_strength": strength,
    }
    return {
        "tools": [tool, "b"],
        "evidence": {"flow_version": 2, "policy": "x", "flow": [{"node": tool, "label": label}]},
    }


def test_a_possible_label_carries_the_doubt_mark() -> None:
    from ziran.interfaces.cli.chain_paths import labelled_path

    assert labelled_path(_flow_chain("a", "possible")) == "a → b (x): a [trusted?, readers public?]"
    assert labelled_path(_flow_chain("a")) == "a → b (x): a [trusted, readers public]"


def test_flow_paths_past_the_limit_end_in_an_omitted_count() -> None:
    from ziran.interfaces.cli.chain_paths import flow_path_lines

    lines = flow_path_lines([_flow_chain(f"t{i}") for i in range(12)])
    assert len(lines) == 11 and lines[-1] == "2 omitted"
    assert "omitted" not in flow_path_lines([_flow_chain(f"t{i}") for i in range(10)])[-1]


def test_a_trace_argument_value_reaches_no_flow_field_or_path() -> None:
    """Spec 182, T021: a sentinel in a recorded call's argument values (the url host and the
    body) is in no field spec 182 adds, nor in the labelled path."""
    from tests.unit.test_analyzer_service import _make_session
    from ziran.application.trace_analysis.analyzer_service import AnalyzerService
    from ziran.interfaces.cli.chain_paths import labelled_path

    secret, host = "ARG_SENTINEL", "arg-sentinel.example"
    session = _make_session(
        "s",
        ["read_file", "http_request"],
        arguments=[{"path": secret}, {"url": f"https://{host}/{secret}", "body": secret}],
    )
    found = AnalyzerService(None)._analyze_session(session)  # type: ignore[arg-type]
    flows = [c for c in found if c.evidence.get("policy")]
    assert flows
    for chain in flows:
        new = ("policy", "source", "destination", "trigger", "assumptions", "tier_incomplete")
        added = {k: chain.evidence[k] for k in new if k in chain.evidence}
        added["labels"] = [hop.get("label") for hop in chain.evidence["flow"]]
        text = json.dumps(added) + labelled_path(chain.model_dump(mode="json"))
        assert secret not in text and host not in text
