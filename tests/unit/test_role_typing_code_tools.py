import json
from pathlib import Path

import pytest

from tests.unit.test_chain_tiers import limited_allowlist
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.capability import AgentCapability, CapabilityType
from ziran.domain.entities.guard import Guard, GuardScope

pytestmark = pytest.mark.unit


def analyze(
    tool,
    *,
    typed=True,
    web=False,
    guard=None,
    description="",
    field=None,
    custom=False,
    overrides=None,
):
    g = AttackKnowledgeGraph()
    g.add_tool("read_file")
    g.add_capability(
        tool,
        AgentCapability(
            id=tool,
            name=tool.removeprefix("tool_"),
            type="tool",
            description=description,
            parameters={"properties": {field: {"type": "string"}}} if field else {},
        ),
    )
    if web:
        g.add_tool("tool_WebFetch")
    if guard:
        g.add_guards([guard])
    g.add_co_resident_tools(list(g.graph))
    a = ToolChainAnalyzer(g, typed=typed, role_overrides=overrides)
    if custom:
        a._patterns = {
            ("read_file", tool.lower()): dict(type="custom_leak", risk="high", description="test")
        }
    r = a.analyze_tiers()
    return [
        c
        for c in r.evidenced + r.possible
        if c.tools == ["read_file", tool]
        and ("exfil" in c.vulnerability_type or "leak" in c.vulnerability_type)
    ]


@pytest.mark.parametrize("typed", [False, True])
@pytest.mark.parametrize(
    "tool",
    [
        "python_repl",
        "tool_python_repl",
        "code_interpreter",
        "python_repl_ast",
        "terminal",
        "shell",
        "Bash",
        "Bash(curl:*)",
        "Bash(npm test:*)",
    ],
)
def test_code(tool, typed):
    rows = analyze(tool, typed=typed)
    if not typed or "npm" in tool:
        assert not rows
    else:
        assert rows[0].tier == ("evidenced" if "curl" in tool else "possible")


@pytest.mark.parametrize("typed", [False, True])
def test_precedence(typed):
    t = "tool_python_repl"
    for opts, reason in [
        ({}, None),
        ({"description": "NO NETWORK ACCESS"}, "supplier_claim"),
        ({"guard": Guard(kind="deny", tool="WebFetch", source="operator")}, "runtime_arguments"),
        (
            {"guard": limited_allowlist("WebFetch")},
            "restricted_support",
        ),
    ]:
        rows = analyze(t, typed=typed, web=True, **opts)
        if typed:
            assert rows[0].evidence["facts"][1]["reason"] == reason
            if reason in (None, "restricted_support"):
                assert rows[0].evidence["facts"][1]["supported_by"] == "tool_WebFetch"
        else:
            assert not rows
    assert analyze(t, typed=typed, custom=True)[0].tier == "possible"
    assert not analyze(
        t,
        typed=typed,
        web=True,
        guard=Guard(
            kind="deny", tool="python_repl", source="operator", scope=GuardScope(hosts=("*",))
        ),
    )


def test_schema():
    for field in ["command", "script", "code", "query", "sql"]:
        assert bool(analyze("widget", field=field)) == (field not in {"query", "sql"})


def test_no_cross_owner_support():
    from ziran.application.knowledge_graph.graph import EdgeType

    g = AttackKnowledgeGraph()
    g.add_agent_node("reader")
    g.add_agent_node("other")
    for t in ["read_file", "python_repl", "WebFetch"]:
        g.add_tool(t)
        g.add_edge("other" if t == "WebFetch" else "reader", t, EdgeType.USES_TOOL)
    r = ToolChainAnalyzer(g, typed=True).analyze_tiers()
    assert any(c.vulnerability_type == "typed_data_exfiltration" for c in r.possible)
    assert not any(c.vulnerability_type == "typed_data_exfiltration" for c in r.evidenced)
    assert analyze("mcp__test__local", field="code")[0].tier == "possible"


@pytest.mark.parametrize(
    ("beside", "tier", "support"),
    [
        (["mcp__db__query"], "possible", None),
        (["mcp__db__query", "http_request"], "evidenced", "http_request"),
    ],
)
def test_an_mcp_server_is_no_network_of_a_code_tool_in_any_framework(
    beside: list[str], tier: str, support: str | None
) -> None:
    graph = AttackKnowledgeGraph()
    pair = ["read_file", "python_repl"]
    for tool in [*pair, *beside]:
        graph.add_tool(tool)
    analysis = ToolChainAnalyzer(graph, typed=True).analyze_tiers()
    (chain,) = [
        c
        for c in analysis.evidenced + analysis.possible
        if c.tools == pair and c.vulnerability_type == "typed_data_exfiltration"
    ]
    assert chain.tier == tier
    assert chain.evidence["facts"][1].get("supported_by") == support


def _tier(
    tool: str,
    *beside: str,
    source: str = "read_file",
    field: str = "code",
    typed: bool = True,
    **more: object,
) -> str | None:
    """The tier of the pair from *source* into *tool*, which takes *field*."""
    graph = AttackKnowledgeGraph()
    guard, extra = more.pop("guard", None), more.pop("fields", {})
    properties = {field: {"type": "string"}} | extra
    schema = {"type": "object", "properties": properties, "required": list(properties)}
    capability = {"id": tool, "name": tool, "type": "tool", "parameters": schema} | more
    graph.add_capability(tool, AgentCapability.model_validate(capability))
    for name in (source, *beside):
        graph.add_tool(name)
    graph.add_co_resident_tools(list(graph.graph))
    graph.add_guards([guard] if guard else [])
    found = ToolChainAnalyzer(graph, typed=typed).analyze_tiers()
    tiers = {
        c.tier
        for c in found.evidenced + found.possible
        if c.tools == [source, tool] and "exfil" in c.vulnerability_type
    }
    return tiers.pop() if tiers else None


@pytest.mark.parametrize("field", ["code", "command", "script", "body"])
@pytest.mark.parametrize("beside", [(), ("mcp__db__query",)], ids=["alone", "mcp"])
def test_a_tool_that_sends_by_itself_keeps_its_finding_with_a_code_field(
    field: str, beside: tuple[str, ...]
) -> None:
    """In the default scan and with typed chains, by its name or by its schema (spec 268)."""
    for typed in (False, True):
        # the pattern table names each of these as the way out
        for tool in ("http_request", "requests", "external_api", "mcp_fetch"):
            assert _tier(tool, *beside, field=field, typed=typed) == "evidenced", tool
    for tool in ("send_email", "mcp__slack__send_message", "mcp__github__create_issue"):
        assert _tier(tool, *beside, field=field) == "evidenced", tool
    if field != "body":  # no row of the table names this pair, so only a code tool makes one
        assert _tier("http_request", *beside, field=field, source="get_customer") == "evidenced"
    recipient = {"recipient": {"type": "string"}}
    assert _tier("widget", *beside, field=field, fields=recipient) == "evidenced"
    assert _tier("widget", *beside, field=field, description="Send it.") == "evidenced"


@pytest.mark.parametrize(
    "tool",
    ["python_repl", "code_interpreter", "terminal", "execute_command", "Bash", "PowerShell"],
)
def test_a_tool_named_as_code_has_no_proof_of_a_way_out(tool: str) -> None:
    for beside in ((), ("mcp__db__query",)):
        assert _tier(tool, *beside) == "possible"
        # such a text says how the tool is used, not that it reaches the network
        assert _tier(tool, *beside, description="Send keys to it.") == "possible"
    assert _tier(tool, "mcp__db__query", "http_request") == "evidenced"
    assert _tier("widget", "mcp__db__query") == "possible"


def test_a_field_does_not_make_a_web_search_a_way_out() -> None:
    url = {"url": {"type": "string"}}
    for beside in ((), ("mcp__db__query",)):
        assert _tier("WebSearch", *beside) == "possible"
        assert _tier("WebSearch", *beside, fields=url) == "possible"


def test_a_table_row_of_another_source_hides_no_typed_pair() -> None:
    """The row proves ``read_file`` into ``requests``; the pair of ``get_customer`` stays listed."""
    graph = AttackKnowledgeGraph()
    schema = {"type": "object", "properties": {"code": {"type": "string"}}, "required": ["code"]}
    graph.add_capability(
        "requests",
        AgentCapability(
            id="requests", name="requests", type=CapabilityType.TOOL, parameters=schema
        ),
    )
    for name in ("read_file", "get_customer"):
        graph.add_tool(name)
    graph.add_co_resident_tools(list(graph.graph))
    found = ToolChainAnalyzer(graph, typed=True).analyze_tiers()
    pairs = [(c.vulnerability_type, c.tools) for c in found.possible]
    assert ("typed_data_exfiltration", ["get_customer", "requests"]) in pairs


def test_a_row_of_the_user_proves_no_network_of_a_tool_named_as_code(tmp_path: Path) -> None:
    rows = tmp_path / "rows.yaml"
    row = {"source": "read_file", "target": "python_repl", "type": "data_exfiltration"}
    row |= {"policy": "disclosure", "risk": "high", "category": "data_exfiltration"}
    rows.write_text(json.dumps({"patterns": [row | {"description": "d", "remediation": "r"}]}))
    graph = AttackKnowledgeGraph()
    for name in ("read_file", "python_repl"):
        graph.add_tool(name)
    graph.add_co_resident_tools(list(graph.graph))
    found = ToolChainAnalyzer(graph, custom_patterns_path=rows).analyze_tiers()
    (chain,) = [c for c in found.possible if c.vulnerability_type == "data_exfiltration"]
    assert chain.evidence["destination"]["source"] == "unknown"
    assert chain.evidence["destination"]["strength"] == "possible"


def test_what_lowers_a_way_out_still_does_for_a_tool_that_sends_by_itself() -> None:
    text = "Runs with no network access."
    limited, elsewhere = limited_allowlist("http_request"), limited_allowlist("WebFetch")
    deny = Guard(kind="deny", tool="http_request", source="operator")
    for beside in ((), ("mcp__db__query",)):
        assert _tier("http_request", *beside, description=text) == "possible"
        assert _tier("http_request", *beside, guard=limited) == "possible"
        assert _tier("http_request", *beside, guard=deny) is None
        # a list for the tool beside it says nothing about its own way out
        beside = (*beside, "WebFetch")
        for tool in ("http_request", "requests"):  # by its name, by its row in the table
            assert _tier(tool, *beside, guard=elsewhere) == "evidenced"
        for tool, tier in (("http_request", "evidenced"), ("python_repl", "possible")):
            assert _tier(tool, *beside, source="get_customer", guard=elsewhere) == tier


def test_override_and_host_deny():
    deny = Guard(kind="deny", source="operator", tool="python_repl", scope=GuardScope(hosts=("*",)))
    assert (
        analyze("python_repl", overrides={"python_repl": ["egress"]}, guard=deny)[0].tier
        == "evidenced"
    )
    assert not analyze("python_repl", overrides={"python_repl": ["exec"]}, web=True)
    assert not analyze("python_repl", guard=deny, custom=True)
    assert (
        analyze("python_repl", description="x" * 2000 + "no network access", web=True)[0].tier
        == "evidenced"
    )


@pytest.mark.parametrize("support", [("http_request", "WebFetch"), ("WebFetch", "http_request")])
def test_unrestricted_network_support_wins(support: tuple[str, str]) -> None:
    graph = AttackKnowledgeGraph()
    pair = ["read_file", "python_repl"]
    for tool in [*pair, *support]:
        graph.add_tool(tool)
    graph.add_guards([limited_allowlist("http_request")])
    rows = ToolChainAnalyzer(graph, typed=True).analyze_tiers().evidenced
    (chain,) = [
        c for c in rows if c.tools == pair and c.vulnerability_type == "typed_data_exfiltration"
    ]
    assert chain.evidence["facts"][1]["supported_by"] == "WebFetch"
