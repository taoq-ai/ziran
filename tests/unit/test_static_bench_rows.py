import pytest

from benchmarks.static.rows import row_identity, scoring_rows
from benchmarks.static.schema import Item
from tests.unit.test_static_bench_schema import sample
from ziran.application.knowledge_graph.chain_analyzer import ChainAnalysis
from ziran.domain.entities.capability import DangerousChain

pytestmark = pytest.mark.unit


def chain(**ev) -> DangerousChain:
    return DangerousChain(
        tools=["r", "s"],
        risk_level="high",
        vulnerability_type="v",
        exploit_description="",
        evidence={"policy": "disclosure", **ev},
    )


def test_owners() -> None:
    item = Item(**sample())
    key = row_identity(chain(), item)
    for c in [chain(scope="%61|a"), chain(agent="a")]:
        assert key == row_identity(c, item)
    assert key != row_identity(chain(), item.model_copy(update={"id": "y"}))
    inv = item.replay[0].tool_inventories[0]
    unit = item.replay[0].model_copy(
        update={"tool_inventories": (inv, inv.model_copy(update={"agent": "b"}))}
    )
    shared = item.model_copy(update={"replay": (unit,)})
    assert key == row_identity(chain(scope="a|a"), shared)
    [r] = scoring_rows([("", ChainAnalysis([chain()], [], []))], shared).rows
    assert r.ambiguous and r.truth == "unresolved"
    result = scoring_rows(
        [
            (
                agent,
                ChainAnalysis(
                    [chain(facts=[{"a": agent}])], [], [], status={"complete": agent == "a"}
                ),
            )
            for agent in "ab"
        ],
        shared,
    )
    assert (
        not result.complete
        and len(result.rows) == 2
        and result.rows[0].facts != result.rows[1].facts
    )


def test_collapse() -> None:
    other = chain()
    other.tools.insert(1, "mid")
    other.vulnerability_type = "v2"
    found = ChainAnalysis([chain(facts=[{"best": True}]), other, other], [], [])
    [r] = scoring_rows(
        [("a", ChainAnalysis([], [chain()], [])), ("a", found)], Item(**sample())
    ).rows
    assert r.collapsed == 4 and r.tier == "evidenced" and r.facts[0]["best"]


def test_uncovered() -> None:
    cycle = chain()
    cycle.chain_type = "cycle"
    single = chain()
    single.tools.pop()
    group = chain()
    group._members = {"a": ["r"]}
    trifecta = chain()
    trifecta.vulnerability_type = "lethal_trifecta"
    analysis = [("", ChainAnalysis([chain(policy=None), cycle, single, trifecta, group], [], []))]
    item = Item(**sample())
    result = scoring_rows(analysis, item)
    assert len(result.uncovered) == 5 and not result.rows and result.inventory is None
    data = sample()
    data["labels"]["reference_inventory"] = data["replay"][0]["tool_inventories"]
    assert scoring_rows(analysis, Item(**data)).inventory is not None


def test_graph_ids() -> None:
    data = sample()
    data["replay"][0]["state"] = {
        "nodes": [{"id": "cap-r", "data": {"name": "r"}}, {"id": "agent-id", "name": "a"}]
    }
    item = Item(**data)
    aliased = chain(scope="agent-id|agent-id")
    aliased.tools[0] = "cap-r"
    assert row_identity(aliased, item) == row_identity(chain(), item)
