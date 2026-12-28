import pytest

from benchmarks.static.agreement import agreement, freeze, overlap, report
from benchmarks.static.schema import Item
from tests.unit.test_static_bench_schema import sample

pytestmark = pytest.mark.unit


def test_kappa() -> None:
    cell = agreement([("yes", "yes"), ("no", "no")] * 4 + [("yes", "no"), ("no", "yes")])
    assert cell.raw == 0.8 and cell.prevalence == (0.5, 0.5) and cell.kappa == pytest.approx(0.6)
    assert freeze([cell] * 6) == "pass"
    assert freeze([cell, agreement([("yes", "no"), ("no", "yes")])]) == "fail"
    constant = agreement([("yes", "no"), ("yes", "yes")])
    assert constant.kappa == "undefined" and freeze([constant]) == "defer"
    assert overlap({"a", "b"}, {"b", "c"}) == 1 / 3


def test_layers() -> None:
    result = report([Item(**sample())])
    assert set(result) == {"source", "egress", "exec", "high_impact", "disclosure", "integrity"}
    assert result["source"].raw == result["disclosure"].raw == 1
    assert freeze(result.values()) == "defer"
