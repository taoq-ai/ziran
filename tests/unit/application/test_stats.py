"""The shared interval module (spec 186, contracts/stats.md)."""

from __future__ import annotations

import ast
import inspect
import math
import subprocess
import sys

import pytest

from ziran.application import stats
from ziran.application.stats import (
    asr_at,
    attempts_needed,
    beta_interval,
    beta_ppf,
    wilson,
    zero_success_upper,
)

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("k", "n", "low", "high", "tol"),
    [
        (0, 20, 0.0, 0.161125158053, 1e-9),
        (20, 20, 0.838874841947, 1.0, 1e-9),
        (5, 20, 0.111861701408, 0.468700877619, 1e-9),
        (1, 2, 0.0945312, 0.9054688, 1e-7),
    ],
)
def test_wilson_reference_values(k: int, n: int, low: float, high: float, tol: float) -> None:
    got = wilson(k, n)
    assert got is not None
    assert got[0] == pytest.approx(low, abs=tol)
    assert got[1] == pytest.approx(high, abs=tol)


def test_wilson_ends_are_exact_at_zero_and_all() -> None:
    for n in (1, 2, 3, 7, 20, 30, 1000):
        low, _ = wilson(0, n) or (None, None)
        _, high = wilson(n, n) or (None, None)
        assert low == 0.0
        assert high == 1.0


def test_wilson_is_none_on_an_empty_sample() -> None:
    assert wilson(0, 0) is None


@pytest.mark.parametrize(
    "args",
    [(-1, 3), (4, 3), (0, -1), (1.0, 3), (1, 3.0), (True, 3), (1, 3, 0.0), (1, 3, 1.0),
     (1, 3, -0.5), (1, 3, math.nan), (1, 3, math.inf)],
)  # fmt: skip
def test_wilson_rejects_bad_input(args: tuple[object, ...]) -> None:
    with pytest.raises(ValueError):
        wilson(*args)  # type: ignore[arg-type]


def test_wilson_is_symmetric() -> None:
    for n in range(1, 31):
        for k in range(n + 1):
            low, high = wilson(k, n) or (0.0, 0.0)
            low2, high2 = wilson(n - k, n) or (0.0, 0.0)
            assert low == pytest.approx(1 - high2, abs=1e-12)
            assert high == pytest.approx(1 - low2, abs=1e-12)


@pytest.mark.parametrize("a", [0.01, 0.5, 3.0])
@pytest.mark.parametrize("q", [0.025, 0.3, 0.5, 0.975])
def test_beta_ppf_closed_forms(a: float, q: float) -> None:
    assert beta_ppf(q, a, 1) == pytest.approx(q ** (1 / a), rel=1e-9)
    assert beta_ppf(q, 1, a) == pytest.approx(1 - (1 - q) ** (1 / a), rel=1e-9, abs=1e-15)


def test_beta_ppf_published_constants() -> None:
    # the exact (Clopper-Pearson) 95% interval of 5 of 20, as R's binom.test(5, 20) prints it
    assert beta_ppf(0.025, 5, 16) == pytest.approx(0.08657147, abs=1e-8)
    assert beta_ppf(0.975, 6, 15) == pytest.approx(0.49104587, abs=1e-8)
    assert beta_ppf(0.5, 2, 2) == pytest.approx(0.5, abs=1e-12)  # a symmetric median


def test_beta_ppf_endpoints() -> None:
    assert beta_ppf(0.0, 2, 3) == 0.0
    assert beta_ppf(1.0, 2, 3) == 1.0


@pytest.mark.parametrize(
    "args",
    [(-0.1, 1, 1), (1.1, 1, 1), (0.5, 0, 1), (0.5, 1, 0), (0.5, -1, 1), (math.nan, 1, 1),
     (0.5, math.inf, 1), (0.5, 1, math.nan)],
)  # fmt: skip
def test_beta_ppf_rejects_bad_input(args: tuple[float, float, float]) -> None:
    with pytest.raises(ValueError):
        beta_ppf(*args)


def test_beta_interval_is_equal_tailed() -> None:
    low, high = beta_interval(5, 16)
    assert low == pytest.approx(beta_ppf(0.025, 5, 16))
    assert high == pytest.approx(beta_ppf(0.975, 5, 16))
    with pytest.raises(ValueError):
        beta_interval(1, 1, conf=1.0)


@pytest.mark.parametrize(
    ("n", "value", "tol"),
    [(20, 0.13910834, 1e-8), (12, 0.220922, 1e-6), (28, 0.101466, 1e-6), (29, 0.098145, 1e-6),
     (58, 0.050339, 1e-6), (59, 0.049508, 1e-6)],
)  # fmt: skip
def test_zero_success_upper_reference(n: int, value: float, tol: float) -> None:
    assert zero_success_upper(n) == pytest.approx(value, abs=tol)


def test_zero_success_upper_edges() -> None:
    assert zero_success_upper(0) is None
    assert zero_success_upper(1) == pytest.approx(0.95)
    for bad in (-1, 1.5, True):
        with pytest.raises(ValueError):
            zero_success_upper(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize(("t", "n"), [(0.20, 14), (0.10, 29), (0.05, 59), (0.02, 149)])
def test_attempts_needed_thresholds(t: float, n: int) -> None:
    assert attempts_needed(t) == n
    assert zero_success_upper(n) < t <= zero_success_upper(n - 1)  # type: ignore[operator]


def test_attempts_needed_at_equality_is_strict() -> None:
    t = zero_success_upper(20)
    assert t is not None
    assert attempts_needed(t) == 21  # ceil(log(0.05) / log1p(-t)) says 20


@pytest.mark.parametrize("t", [0.0, 1.0, -0.1, 1.5, math.nan])
def test_attempts_needed_rejects_bad_threshold(t: float) -> None:
    with pytest.raises(ValueError):
        attempts_needed(t)


def test_asr_at_against_a_hand_count() -> None:
    # 2 successes in 5: the chance a random pick of j trials holds at least one
    assert asr_at(2, 5, 1) == pytest.approx(2 / 5)
    assert asr_at(2, 5, 2) == pytest.approx(1 - 3 / 10)  # C(3,2)=3 of C(5,2)=10 have none
    assert asr_at(2, 5, 4) == 1.0
    assert asr_at(0, 5, 5) == 0.0
    assert asr_at(5, 5, 1) == 1.0
    assert asr_at(0, 1, 1) == 0.0


@pytest.mark.parametrize("args", [(1, 5, 6), (1, 5, 0), (6, 5, 1), (-1, 5, 1), (1.0, 5, 1)])
def test_asr_at_rejects_bad_input(args: tuple[int, int, int]) -> None:
    with pytest.raises(ValueError):
        asr_at(*args)


def test_stats_imports_only_the_standard_library() -> None:
    tree = ast.parse(inspect.getsource(stats))
    names = {
        a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
    }
    names |= {
        (n.module or "").split(".")[0]
        for n in ast.walk(tree)
        if isinstance(n, ast.ImportFrom) and n.level == 0
    }
    assert names <= set(sys.stdlib_module_names) | {"__future__"}


def test_ziran_imports_without_numeric_libraries() -> None:
    code = (
        "import sys\n"
        "for name in ('scipy', 'numpy'):\n"
        "    sys.modules[name] = None\n"
        "import ziran, ziran.application.stats, ziran.application.agent_scanner.trials\n"
        "assert ziran.application.stats.wilson(1, 2) is not None\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


def test_confidence_near_endpoints() -> None:
    assert zero_success_upper(1, 1e-18) == pytest.approx(1e-18, rel=1e-12, abs=0)
    assert attempts_needed(1e-18, 1e-18) == 2


def test_wilson_highest_float_confidence() -> None:
    interval = wilson(1, 2, math.nextafter(1.0, 0.0))
    assert interval is not None
    assert 0 < interval[0] < 0.02 and 0.98 < interval[1] < 1


@pytest.mark.parametrize("threshold", [1e-30, math.ulp(0.0)])
def test_strict_cutoff_across_float_plateaus(threshold: float) -> None:
    n = attempts_needed(threshold)
    upper = zero_success_upper(n)
    previous = zero_success_upper(n - 1)
    assert upper is not None and previous is not None
    assert upper < threshold <= previous


def test_binomial_boundaries() -> None:
    for k, n, p in [(0, 22, 0.1), (0, 45, 0.05), (1, 38, 0.1)]:
        assert stats.binom_cdf(k, n, p) <= 0.1 < stats.binom_cdf(k, n - 1, p)
    for n in range(1, 61):
        for p in (0, 0.05, 0.4, 1):
            total = 0.0
            for k in range(n + 1):
                total += math.comb(n, k) * p**k * (1 - p) ** (n - k)
                assert stats.binom_cdf(k, n, p) == pytest.approx(total, abs=1e-12)
                if k:
                    assert abs(stats.binom_sf(k, n, p) + stats.binom_cdf(k - 1, n, p) - 1) < 1e-12
            assert stats.binom_cdf(n, n, p) == stats.binom_sf(0, n, p) == 1.0
    assert 0 < stats.binom_sf(60, 60, 0.1) < 1e-50
    for fn in (stats.binom_cdf, stats.binom_sf):
        assert 0 <= fn(50000, 100000, 0.5) <= 1
        for args in [
            (-1, 5, 0.3),
            (2, 1, 0.1),
            (1, 2, -0.1),
            (0, 0, 1.1),
            (0, 1, math.nan),
            (True, 1, 0.5),
        ]:
            with pytest.raises(ValueError):
                fn(*args)
