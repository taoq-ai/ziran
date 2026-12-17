import pytest

from benchmarks.static.replay import restore, run, snapshot
from benchmarks.static.schema import Replay
from tests.integration.test_flow_adapters import MCP_PAIR, analyse, mcp_adapter
from tests.unit.test_flow_observations import graph
from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis, ToolChainAnalyzer
from ziran.application.static_analysis import claude_code_audit as audit

pytestmark = pytest.mark.unit


async def test_mcp() -> None:
    g, expected = await analyse(mcp_adapter(MCP_PAIR))
    unit = Replay.model_validate_json(snapshot(g).model_dump_json())
    unit.state["flow"] = "ignore"
    restored = restore(unit)
    assert restored.tool_inventories == g.tool_inventories
    assert restored.context_sets == g.context_sets
    assert run([unit])[0][1] == expected


def test_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    units = []
    original = ToolChainAnalyzer.analyze_tiers

    def capture(self: ToolChainAnalyzer, **kwargs: bool) -> ChainAnalysis:
        units.append(snapshot(self.graph, unit=name, **kwargs))
        return original(self, **kwargs)

    monkeypatch.setattr(ToolChainAnalyzer, "analyze_tiers", capture)
    expected = []
    for name in ("a", "b"):
        expected.append(
            audit.agent_analysis(
                audit.ClaudeCodeAgent(name=name, file=name, body_line=1, tools=["Read", "Bash"])
            )
        )
    monkeypatch.undo()
    actual = run([Replay.model_validate_json(u.model_dump_json()) for u in units])
    assert [(a.evidenced, a.possible) for _, a in actual] == [
        (a.evidenced, a.possible) for a in expected
    ]
    assert all(u.include_cycles is False for u in units)


def test_settings() -> None:
    g = graph()
    g.operator_config_valid = False
    g.trifecta_roles = {"r": frozenset(["source"])}
    unit = snapshot(g, role_overrides={"read_file": ["source"]})
    copy = restore(Replay.model_validate_json(unit.model_dump_json()))
    assert not copy.operator_config_valid and copy.trifecta_roles == g.trifecta_roles
    assert copy.blast_radius_config == g.blast_radius_config
    assert run([unit], "typed")


@pytest.mark.parametrize(
    "bad",
    [
        dict(nodes=[dict(id="r", node_type="capability", data=dict(type="tool"))]),
        dict(flow_observations=[{}]),
        dict(tool_inventories=[{}]),
    ],
)
def test_bad(bad: dict) -> None:
    with pytest.raises(ValueError):
        restore(Replay(state=bad, tool_inventories=bad.get("tool_inventories", [])))


def test_snapshot_is_independent() -> None:
    from tests.unit.test_chain_tiers import limited_allowlist
    from tests.unit.test_flow_observations import OUT, mark_observed

    g = graph()
    g.add_guards([limited_allowlist("send_email")])
    mark_observed(g, OUT, provenance="attempt", linked_by="model")
    state = g.export_state()
    state["flow"] = {"display": "only"}
    unit = snapshot(g)
    assert "flow" in state and "flow" not in unit.state
    copy = restore(Replay.model_validate_json(unit.model_dump_json()))
    assert copy.guards == g.guards and copy.flow_observations == g.flow_observations


def test_lossy_item_rejected_at_load() -> None:
    from benchmarks.static.schema import Item
    from tests.unit.test_static_bench_schema import sample

    data = sample()
    data["replay"][0]["state"] = {"flow_observations": [{}]}
    with pytest.raises(ValueError):
        Item(**data)
