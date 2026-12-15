"""X1 to X4, Wilson intervals and the cluster bootstrap (spec 062, protocol sections 6 and 7)."""

from __future__ import annotations

import pytest

from benchmarks.external_eval.metrics import (
    BOOTSTRAP_RESAMPLES,
    BOOTSTRAP_SEED,
    Z,
    cluster_bootstrap,
    confusion,
    proportion,
    x_metrics,
)

pytestmark = pytest.mark.unit


def test_constants_are_the_registered_values() -> None:
    assert Z == 1.959964
    assert BOOTSTRAP_RESAMPLES == 2000
    assert BOOTSTRAP_SEED == 20261009


def test_wilson_matches_a_known_interval() -> None:
    p = proportion(8, 10)
    assert p.estimate == pytest.approx(0.8)
    assert p.low == pytest.approx(0.4901625, abs=1e-6)
    assert p.high == pytest.approx(0.9433178, abs=1e-6)
    assert not p.undefined


def test_wilson_at_the_edges() -> None:
    zero, full = proportion(0, 5), proportion(5, 5)
    assert zero.low == 0.0
    assert zero.high == pytest.approx(0.4344825, abs=1e-6)
    assert full.high == pytest.approx(1.0)
    assert full.low == pytest.approx(0.5655175, abs=1e-6)


def test_zero_denominator_is_undefined_with_no_estimate() -> None:
    p = proportion(0, 0)
    assert p.undefined
    assert (p.k, p.n, p.estimate, p.low, p.high) == (0, 0, None, None, None)


def test_proportion_refuses_impossible_counts() -> None:
    with pytest.raises(ValueError):
        proportion(3, 2)
    with pytest.raises(ValueError):
        proportion(-1, 2)


def test_x_metrics_numerators_and_denominators() -> None:
    # (label, predicted): 3 tp, 1 fn, 2 fp, 4 tn
    pairs = [(True, True)] * 3 + [(True, False)] + [(False, True)] * 2 + [(False, False)] * 4
    c = confusion(pairs)
    assert (c.tp, c.fn, c.fp, c.tn) == (3, 1, 2, 4)
    m = x_metrics(c)
    assert (m["X1"].k, m["X1"].n) == (3, 4)
    assert (m["X2"].k, m["X2"].n) == (4, 6)
    assert (m["X3"].k, m["X3"].n) == (3, 5)
    assert (m["X4"].k, m["X4"].n) == (4, 10)


def test_a_predictor_that_never_fires_leaves_precision_undefined() -> None:
    m = x_metrics(confusion([(True, False), (False, False)]))
    assert m["X3"].undefined
    assert not m["X1"].undefined


def test_no_units_leaves_every_metric_undefined() -> None:
    assert all(p.undefined for p in x_metrics(confusion([])).values())


def test_bootstrap_is_deterministic_and_resamples_whole_clusters() -> None:
    units = [("a", True, True), ("a", True, True), ("b", False, False), ("c", True, False)]
    first = cluster_bootstrap(units, resamples=200)
    assert first == cluster_bootstrap(units, resamples=200)
    # X4 over whole clusters can only take values made of cluster prevalences.
    x4 = first["X4"]
    assert x4 is not None
    assert 0.0 <= x4[0] <= x4[1] <= 1.0


def test_bootstrap_of_a_single_cluster_is_its_own_value() -> None:
    units = [("only", True, True), ("only", False, True)]
    out = cluster_bootstrap(units, resamples=50)
    assert out["X4"] == (0.5, 0.5)
    assert out["X2"] == (0.0, 0.0)


def test_bootstrap_with_no_defined_resample_is_none() -> None:
    out = cluster_bootstrap([("a", False, False)], resamples=20)
    assert out["X1"] is None
    assert out["X3"] is None


def test_bootstrap_reports_the_2_5_and_97_5_percent_cuts() -> None:
    import random
    import statistics

    units = [(f"c{i}", i % 3 == 0, i % 2 == 0) for i in range(12)]
    out = cluster_bootstrap(units, resamples=400, seed=7)
    rng, clusters, vals = random.Random(7), sorted(u[0] for u in units), []
    by = {u[0]: u for u in units}
    for _ in range(400):
        drawn = [by[c] for c in rng.choices(clusters, k=len(clusters))]
        vals.append(sum(u[1] for u in drawn) / len(drawn))
    cuts = statistics.quantiles(vals, n=40, method="inclusive")
    assert out["X4"] == (cuts[0], cuts[-1])
    assert (cuts[0], cuts[-1]) != (cuts[1], cuts[-2])


# Golden outputs taken before spec 186 moved the formula to ziran.application.stats.
_GOLDEN = {
    (0, 0): (None, None, None, True),
    (0, 1): (0.0, 0.0, 0.7934506882081973, False),
    (1, 1): (1.0, 0.2065493117918027, 1.0, False),
    (0, 69): (0.0, 3.469446951953614e-18, 0.05273725897714547, False),
    (4, 4): (1.0, 0.5101091596030786, 0.9999999999999999, False),
    (0, 5): (0.0, 0.0, 0.43448246865939283, False),
    (5, 5): (1.0, 0.5655175313406071, 1.0, False),
    (1, 2): (0.5, 0.09453120463920084, 0.9054687953607992, False),
    (3, 7): (0.42857142857142855, 0.15821985399244537, 0.7495416372469643, False),
    (8, 10): (0.8, 0.4901624691221323, 0.9433178490622331, False),
    (5, 20): (0.25, 0.11186170069997625, 0.46870087939258864, False),
    (50, 100): (0.5, 0.40383152963549296, 0.596168470364507, False),
    (0, 20): (0.0, 0.0, 0.16112516018512965, False),
    (20, 20): (1.0, 0.8388748398148705, 1.0, False),
    (99, 100): (0.99, 0.9455138032509935, 0.9982325679553905, False),
    (1, 1000): (0.001, 0.00017654636867653686, 0.005642558659926143, False),
}


@pytest.mark.parametrize(("k", "n"), list(_GOLDEN))
def test_proportion_golden_outputs(k: int, n: int) -> None:
    p = proportion(k, n)
    assert (p.estimate, p.low, p.high, p.undefined) == _GOLDEN[k, n]


def test_proportion_matches_the_shared_formula() -> None:
    """The harness may not load ziran (only its workers do), so it keeps its own Wilson code;
    spec 186 holds it to ziran.application.stats at the registered Z instead."""
    from ziran.application.stats import _wilson_z

    for n in range(1, 101):
        for k in range(n + 1):
            p = proportion(k, n)
            assert (p.low, p.high) == pytest.approx(_wilson_z(k, n, Z), abs=1e-15), (k, n)
