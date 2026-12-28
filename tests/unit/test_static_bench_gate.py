import pytest

from benchmarks.static.regression import check_mutants, compare, head_only, score
from benchmarks.static.splits import load
from tests.unit.test_static_bench_fixtures import ROOT

pytestmark = pytest.mark.unit


def test_mutants() -> None:
    items, ids = load(ROOT, "dev")
    base = score(items, ids, "m", "v")
    assert head_only(base, items, set()).verdict == "no_base"
    results = check_mutants(items, ids, base)
    assert len(results) == 5 and all(v.verdict in ("blocked", "fail") for v in results.values())


def test_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    items, ids = load(ROOT, "dev")
    items = {"curl": items["curl"]}
    base = score(items, ids, "m", "v")
    head = base.model_copy(deep=True)
    old = head.results["typed"]["curl"]
    key = next(r.id for r in old.rows if r.truth == "positive")
    head.results["typed"]["curl"] = old.model_copy(update={"rows": ()})
    monkeypatch.setattr("benchmarks.static.regression.loss", lambda *a: pytest.fail("sparse"))
    assert compare(base, base, items, ids, set()).verdict == "inconclusive"
    assert compare(base, head, items, ids, set()).verdict == "blocked"
    assert head_only(head, items, set()).verdict == "blocked"
    assert head_only(head, items, {key}).verdict == "no_base"
    for field in ("manifest", "schema_version", "data_version"):
        with pytest.raises(ValueError):
            compare(base, head.model_copy(update={field: "bad"}), items, ids, set())
    x = items["curl"].model_copy(deep=True)
    items["curl"] = x.model_copy(
        update={"labels": x.labels.model_copy(update={"flows": (), "closed_world": True})}
    )
    assert compare(base, head, items, ids, {key}).verdict == "review"
    flagged = old.model_copy(
        update={
            "rows": (old.rows[0].model_copy(update={"tier": "evidenced", "truth": "negative"}),)
        }
    )
    base.results["typed"]["curl"] = flagged
    assert head_only(base, items, set()).verdict == "fail"
    assert compare(head, base, items, ids, set()).verdict == "fail"


def test_paired_loss_margin() -> None:
    from benchmarks.static.regression import loss

    base = [(100, 100)] * 10
    assert loss(base, [(90, 100)] * 10)
    assert not loss(base, [(99, 100)] * 10)


def test_dense() -> None:
    items, ids = load(ROOT, "dev")
    base = score(items, ids, "m", "v")
    assert compare(base, base, items, ids, set()).verdict == "pass"


def test_accepted_loss() -> None:
    items, ids = load(ROOT, "dev")
    base = score(items, ids, "m", "v")
    head = base.model_copy(deep=True)
    old = head.results["typed"]["curl"]
    positive = next(r for r in old.rows if r.truth == "positive")
    head.results["typed"]["curl"] = old.model_copy(
        update={"rows": tuple(r for r in old.rows if r != positive)}
    )
    assert compare(base, head, items, ids, {positive.id}).verdict == "pass"
    assert compare(base, head, items, ids, set()).verdict == "blocked"


def test_benign_gain_exclusions() -> None:
    items, ids = load(ROOT, "dev")
    item = items["allowlist"]
    items = {item.id: item}
    base = score(items, ids, "m", "v")
    head = base.model_copy(deep=True)
    projection = head.results["default"][item.id]
    (row,) = projection.rows
    assert row.tier == "possible"
    evidenced = row.model_copy(update={"tier": "evidenced"})
    head.results["default"][item.id] = projection.model_copy(update={"rows": (evidenced,)})

    # An existing evidenced row is not a gain. Only head-only checks honor the allowlist.
    assert compare(head, head, items, ids, set()).verdict == "inconclusive"
    assert head_only(head, items, {row.id}).verdict == "no_base"
    gain = compare(base, head, items, ids, {row.id})
    assert (gain.verdict, gain.category) == ("fail", "benign_gain")

    labels = item.labels.model_copy(update={"closed_world": False})
    items[item.id] = item.model_copy(update={"labels": labels})
    assert compare(base, head, items, ids, set()).verdict == "inconclusive"
