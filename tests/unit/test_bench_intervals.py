import pytest

from benchmarks.intervals import summary

pytestmark = pytest.mark.unit


def test_ratio() -> None:
    small = summary([(1, 1), (0, 3), (0, 0)])
    assert small["pooled"] == 0.25 and small["mean"] == 0.5 and small["components"] == 2
    assert small["status"] == "inconclusive"
    assert summary([(0, 0)])["pooled"] is None and summary([(0, 0)])["reason"]
    for n in (10, 29):
        assert "interval" not in summary([(1, 1)] * n)
    data = [(1, 1), (0, 1)] * 15
    assert summary(data) == summary(data)
    assert summary([(1, 1)] * 30)["degenerate"]
