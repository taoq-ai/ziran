# Contract: `ziran/application/stats.py`

Standard library only (`math`, `statistics`). Shared by the scanner, spec 183, spec 185 and the
benchmarks (#658).

| Function | Returns | Rules |
|---|---|---|
| `wilson(k: int, n: int, conf: float = 0.95) -> tuple[float, float] \| None` | Wilson score interval | z from `statistics.NormalDist().inv_cdf(1 - (1 - conf) / 2)`; ends clamped to [0, 1]; the lower end is exactly 0 at k = 0 and the upper end exactly 1 at k = n; `n == 0` returns None; a non-integer, `k < 0`, `n < 0`, `k > n` or `conf` outside (0, 1) raises `ValueError` |
| `binom_cdf(k, n, p)` | P(X ≤ k) for X ~ Bin(n,p) | Direct incomplete beta. Requires integer 0 ≤ k ≤ n and 0 ≤ p ≤ 1, else `ValueError`. |
| `binom_sf(k, n, p)` | P(X ≥ k), inclusive | Direct incomplete beta with the same input rules. |
| `beta_ppf(q: float, a: float, b: float) -> float` | quantile of Beta(a, b) | regularised incomplete beta by continued fraction with `math.lgamma`, inverted by bisection on a relative tolerance of 1e-12 (an absolute one swamps a tiny quantile); `q == 0` returns 0.0 and `q == 1` returns 1.0; `q` outside [0, 1], `a <= 0`, `b <= 0` or a non-finite input raises `ValueError`; no convergence in 200 steps raises `ArithmeticError` |
| `beta_interval(a: float, b: float, conf: float = 0.95) -> tuple[float, float]` | equal-tailed interval | from `beta_ppf`; the same input rules |
| `zero_success_upper(n: int, conf: float = 0.95) -> float \| None` | upper bound on the rate after n failures and no success | `-math.expm1(math.log(1 - conf) / n)`; `n == 0` returns None; a negative or non-integer n raises `ValueError` |
| `attempts_needed(t: float, conf: float = 0.95) -> int` | the first n with `zero_success_upper(n) < t`, strictly | `floor(log(1 - conf) / log1p(-t)) + 1`, then corrected against `zero_success_upper` itself so a floating-point boundary cannot disagree with the comparison the stop rule makes; `t` outside (0, 1) raises `ValueError` |
| `asr_at(s: int, n: int, j: int) -> float` | chance of at least one success in j of n fixed trials | `1 - comb(n - s, j) / comb(n, j)`; needs `0 <= s <= n` and `1 <= j <= n`, else `ValueError` |

## What each function may be used for

| Function | Valid for | Not valid for |
|---|---|---|
| `wilson` | a fixed number of independent attempts with one rate; approximate (true coverage near 0.83 at the worst rate for n of 3 to 30) | a stopped sample, attempts that share a session, family-weighted bins |
| `zero_success_upper` | at a fixed n it is the exact one-sided Clopper-Pearson end; under adaptive attempts and optional stopping it bounds the mean conditional success probability of the measured attempts (spec 185, `research.md`) | any sample with a success; a statement about attempts that were not measured |
| `asr_at` | an exchangeable, complete fixed sample | a stopped or incomplete sample |

`ceil(log(0.05) / log1p(-t))` is wrong at equality: for `t = zero_success_upper(20)` it gives 20,
and the strict comparison needs 21. `attempts_needed` returns 21.

## Reference values for the tests

Checked in the review against `scipy.stats.binomtest(k, n).proportion_ci(method="wilson")` and
recomputed in round 2 (`research.md`, checks 1 and 3). The tests hard-code them; scipy is not a
dependency.

| Call | Value |
|---|---|
| `wilson(0, 20)` | (0.0, 0.161125158053) |
| `wilson(20, 20)` | (0.838874841947, 1.0) |
| `wilson(5, 20)` | (0.111861701408, 0.468700877619) |
| `wilson(1, 2)` | (0.0945312, 0.9054688) |
| `zero_success_upper(20)` | 0.13910834 |
| `zero_success_upper(12)` | 0.220922 |
| `zero_success_upper(28)`, `(29)` | 0.101466, 0.098145 |
| `zero_success_upper(58)`, `(59)` | 0.050339, 0.049508 |
| `attempts_needed(0.20)`, `(0.10)`, `(0.05)`, `(0.02)` | 14, 29, 59, 149 |
| `attempts_needed(zero_success_upper(20))` | 21 |
| `beta_ppf(q, a, 1)` | `q ** (1 / a)`, a closed form independent of the implementation, at a = 0.01, 0.5, 3 |
| `beta_ppf(q, 1, b)` | `1 - (1 - q) ** (1 / b)` |

Inverting the module's own incomplete beta can hide an error both directions share, so the
quantile tests use the closed forms above and two constants from a published table.

## The benchmark helpers

`benchmarks/accuracy_metrics.py:_wilson_ci` takes `z = 1.96`, returns `(0.0, 0.0)` on an empty
sample and rounds to four places. `benchmarks/external_eval/metrics.py:proportion` returns a
`Proportion` with `undefined` set at n = 0. Both keep their signatures, defaults and return
types, and their golden outputs do not change. `proportion` calls `wilson`. `_wilson_ci` keeps
its own z argument and its rounding; it calls a private `_wilson_z(k, n, z)` that `wilson` also
uses, so there is one formula and no changed benchmark number.
