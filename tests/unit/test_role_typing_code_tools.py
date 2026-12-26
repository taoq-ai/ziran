import pytest

from tests.unit.test_chain_tiers import limited_allowlist
from ziran.application.knowledge_graph.chain_analyzer import ToolChainAnalyzer
from ziran.application.knowledge_graph.graph import AttackKnowledgeGraph
from ziran.domain.entities.capability import AgentCapability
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
