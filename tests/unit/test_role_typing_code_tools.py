import pytest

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
            {"guard": Guard(kind="network_allowlist", tool="WebFetch", source="operator")},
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
