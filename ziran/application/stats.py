"""Small-sample intervals and bounds, standard library only (spec 186, contracts/stats.md).

Shared by the scanner and the benchmarks. ``wilson`` is an approximation for a fixed number of
independent attempts with one success rate; it has no coverage guarantee under a stopping rule
that reads outcomes. ``zero_success_upper`` is the one bound that holds under adaptive stopping
(spec 185). Which sample each function is valid for is in the contract.
"""

from __future__ import annotations

import math
from statistics import NormalDist

_STEPS = 200  # bisection steps for beta_ppf
_REL_TOL = 1e-12
_CF_STEPS = 300
_TINY = 1e-300


def _count(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    return value


def _conf(conf: float) -> float:
    if not (isinstance(conf, int | float) and math.isfinite(conf) and 0 < conf < 1):
        raise ValueError(f"confidence must lie in (0, 1), got {conf!r}")
    return float(conf)


def _wilson_z(k: int, n: int, z: float) -> tuple[float, float]:
    """The Wilson score interval of *k* of *n* at normal quantile *z* (n above 0), clamped."""
    p = k / n
    z2 = z * z
    centre = (p + z2 / (2 * n)) / (1 + z2 / n)
    half = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / (1 + z2 / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def wilson(k: int, n: int, conf: float = 0.95) -> tuple[float, float] | None:
    """Wilson score interval of *k* successes in *n* attempts; None when *n* is 0."""
    k, n, conf = _count("k", k), _count("n", n), _conf(conf)
    if k < 0 or n < 0 or k > n:
        raise ValueError(f"impossible proportion {k}/{n}")
    if n == 0:
        return None
    # The upper tail can round to 1. Use symmetry and keep exact endpoints here
    # so the registered benchmark still reproduces its original floating-point output.
    low, high = _wilson_z(k, n, -NormalDist().inv_cdf((1 - conf) / 2))
    return (0.0 if k == 0 else low), (1.0 if k == n else high)


def _finite(*values: float) -> None:
    for v in values:
        if isinstance(v, bool) or not isinstance(v, int | float) or not math.isfinite(v):
            raise ValueError(f"expected a finite number, got {v!r}")


def _betacf(x: float, a: float, b: float) -> float:
    """Continued fraction of the incomplete beta (modified Lentz)."""
    qab, qap, qam = a + b, a + 1, a - 1
    c, d = 1.0, 1 - qab * x / qap
    d = 1 / (d if abs(d) > _TINY else _TINY)
    h = d
    for m in range(1, _CF_STEPS + 1):
        m2 = 2 * m
        for aa in (
            m * (b - m) * x / ((qam + m2) * (a + m2)),
            -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2)),
        ):
            d = 1 + aa * d
            d = 1 / (d if abs(d) > _TINY else _TINY)
            c = 1 + aa / c
            c = c if abs(c) > _TINY else _TINY
            h *= d * c
        if abs(d * c - 1) < 1e-15:
            return h
    raise ArithmeticError("incomplete beta did not converge")


def _ibeta(x: float, a: float, b: float) -> float:
    """The regularised incomplete beta I_x(a, b)."""
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    lbeta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    front = math.exp(lbeta + a * math.log(x) + b * math.log1p(-x))
    if x < (a + 1) / (a + b + 2):
        return front * _betacf(x, a, b) / a
    return 1 - front * _betacf(1 - x, b, a) / b


def beta_ppf(q: float, a: float, b: float) -> float:
    """The *q* quantile of Beta(*a*, *b*): bisection on ``log x``, to a relative 1e-12."""
    _finite(q, a, b)
    if not 0 <= q <= 1 or a <= 0 or b <= 0:
        raise ValueError(f"beta_ppf needs q in [0, 1] and positive shapes, got {q}, {a}, {b}")
    if q == 0:
        return 0.0
    if q == 1:
        return 1.0
    # in log space, so a quantile as small as 1e-300 is found to a relative tolerance
    lo, hi = math.log(5e-324), 0.0
    for _ in range(_STEPS):
        mid = (lo + hi) / 2
        if _ibeta(math.exp(mid), a, b) < q:
            lo = mid
        else:
            hi = mid
        x_lo, x_hi = math.exp(lo), math.exp(hi)
        if x_hi - x_lo <= _REL_TOL * x_hi:
            return (x_lo + x_hi) / 2
    raise ArithmeticError("beta_ppf did not converge")


def beta_interval(a: float, b: float, conf: float = 0.95) -> tuple[float, float]:
    """The equal-tailed *conf* interval of Beta(*a*, *b*)."""
    tail = (1 - _conf(conf)) / 2
    return beta_ppf(tail, a, b), beta_ppf(1 - tail, a, b)


def zero_success_upper(n: int, conf: float = 0.95) -> float | None:
    """One-sided upper bound after n measured failures and no success, None at n=0.

    For adaptive stopping this bounds the mean conditional probability of the
    measured event along that sequence (spec 185, research.md, Ville's inequality).
    """
    n, conf = _count("n", n), _conf(conf)
    if n < 0:
        raise ValueError(f"n must not be negative, got {n}")
    if n == 0:
        return None
    # Divide as integers so even n beyond the float range has a defined quotient.
    num, den = math.log1p(-conf).as_integer_ratio()
    return -math.expm1(num / (den * n))


def attempts_needed(t: float, conf: float = 0.95) -> int:
    """The first n whose ``zero_success_upper(n)`` is strictly below *t*."""
    _finite(t)
    conf = _conf(conf)
    if not 0 < t < 1:
        raise ValueError(f"threshold must lie in (0, 1), got {t}")
    a, b = math.log1p(-conf).as_integer_ratio()
    c, d = math.log1p(-t).as_integer_ratio()
    n = (a * d) // (b * c) + 1

    # Correct floor + 1 against the actual rounded bound. At tiny thresholds
    # many consecutive integers can have the same bound, so bisect that plateau.
    def below(count: int) -> bool:
        upper = zero_success_upper(count, conf)
        return upper is not None and upper < t

    lo, hi = 0, n
    while not below(hi):
        lo, hi = hi, 2 * hi
    if not below(hi - 1):
        return hi
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if below(mid):
            hi = mid
        else:
            lo = mid
    return hi


def asr_at(s: int, n: int, j: int) -> float:
    """Chance that *j* of *n* fixed trials, *s* of them successes, hold at least one success."""
    s, n, j = _count("s", s), _count("n", n), _count("j", j)
    if not (0 <= s <= n and 1 <= j <= n):
        raise ValueError(f"asr_at needs 0 <= s <= n and 1 <= j <= n, got {s}, {n}, {j}")
    return 1 - math.comb(n - s, j) / math.comb(n, j)


def _binomial(k: int, n: int, p: float) -> None:
    _finite(p)
    if not (0 <= _count("k", k) <= _count("n", n) and 0 <= p <= 1):
        raise ValueError("expected 0 <= k <= n and 0 <= p <= 1")


def binom_cdf(k: int, n: int, p: float) -> float:
    """P(X <= k) for X distributed as Bin(n, p)."""
    _binomial(k, n, p)
    return 1.0 if k == n else _ibeta(1 - p, n - k, k + 1)


def binom_sf(k: int, n: int, p: float) -> float:
    """P(X >= k), including k, evaluated directly even in the far tail."""
    _binomial(k, n, p)
    return 1.0 if k == 0 else _ibeta(p, k, n - k + 1)
