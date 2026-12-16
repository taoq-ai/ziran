import pytest

from benchmarks.static.evaluate import cells, counts, ratios, universe
from benchmarks.static.rows import scoring_rows
from benchmarks.static.schema import Item
from tests.unit.test_static_bench_rows import ChainAnalysis, chain
from tests.unit.test_static_bench_schema import sample

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("closed", [True, False])
def test_candidates(closed: bool) -> None:
    x = sample()
    x["labels"]["closed_world"] = closed
    x["labels"]["flows"][0].update(reachable="no", first="no", second="no", no_reason="no_carrier")
    item = Item(**x)
    candidates = universe(item)
    outside = chain(policy="integrity")
    before = scoring_rows(
        [("", ChainAnalysis([chain(), outside], [], [], status={"complete": False}))], item
    )
    assert universe(item) == candidates and before.rows[0].truth == "negative"
    assert before.rows[1].truth == ("negative" if closed else "unresolved")
    assert set(candidates.values()) == ({"negative"} if closed else {"negative", "unresolved"})
    c = counts(item, before, "union")
    assert c["incomplete_analysis"] == 1 and c["benign"] == int(closed)
    assert c["FP"] == 1 + closed


def test_other_tier() -> None:
    x = sample()
    x["labels"]["closed_world"] = False
    x["labels"]["flows"] = []
    item = Item(**x)
    found = scoring_rows([("", ChainAnalysis([chain()], [], []))], item)
    a, b = [counts(item, found, t) for t in ("evidenced", "possible")]
    assert a["U_f"] == 1 and b["U_f"] == 0 and a["U_m"] + 1 == b["U_m"]
    assert {k[0] for k in cells({"x": item})} == {"typed", "default"}


def test_formulas() -> None:
    from collections import Counter

    values = ratios(Counter(TP=2, FP=1, U_f=3, U_m=4, P=5, items=2, benign=1, flagged_benign=1))
    assert list(values.values()) == [
        (2, 6),
        (5, 6),
        (2, 3),
        (2, 9),
        (5, 8),
        (2, 5),
        (400, 2),
        (1, 1),
        (3, 6),
    ]


def test_separate_contexts() -> None:
    x = sample()
    x["labels"]["flows"] = []
    x["replay"][0]["state"] = {"context_sets": [["r"], ["s"]]}
    assert not universe(Item(**x))
    x["replay"][0]["state"] = {"context_sets": [["r", "s"]]}
    assert len(universe(Item(**x))) == 2


def test_inventory_line() -> None:
    from benchmarks.static.evaluate import report

    x = sample()
    x["labels"]["reference_inventory"] = x["replay"][0]["tool_inventories"]
    x["labels"]["closed_world"] = False
    item = Item(**x)
    group = chain(agent="a")
    group._members = {"a": ["r"]}
    projection = scoring_rows([("", ChainAnalysis([group], [], []))], item)
    table = report(
        {"x": item}, {mode: {"x": projection} for mode in ("typed", "default")}, {"x": "c"}
    )
    assert all(c["inventory"] == {"x": {"a": True}} for c in table.values())
