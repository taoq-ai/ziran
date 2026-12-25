# Contract: the scheduler simulations

Both are synthetic: rates are made up, no agent or model is involved, and counts may be
committed. Policies see only what the named condition allows; they never see a hidden rate or
the outcome tape. Reference run: `review-sim/sched_sim_r2.py` in the design scratchpad, whose
numbers are in `research.md`.

## Random streams

Three keyed streams, so nothing a policy does can change a world or an outcome:

| Stream | Key | Used for |
|---|---|---|
| world | `world/{w}` | the shuffle of chain classes and one label uniform per chain, shared by every label-error setting |
| tape | `tape/{w}/{chain}/{a}` | the four stage uniforms of the chain's a-th local attempt |
| policy | the planner's own keyed draws (FR-004) | `thompson` only |

An outcome depends on the world, the chain and the chain's local attempt number, and on nothing
else. Running the policies in another order, or one policy alone, gives the same counts (case E).

## Unit simulation (`tests/unit/application/test_chain_scheduler_sim.py`)

The simulation itself is in `benchmarks/chain_schedule.py`; the test imports it and holds the assertions.

| Setting | Value |
|---|---|
| chains | 12 per world, shuffled; 4 high-rate and 8 low-rate; equal impact and betweenness; supplied in chain-key order, so the legacy tie rule and the new one agree |
| stages | four, passed in order. High-rate stage rates 0.90, 0.70, 0.80, 0.61 (product 0.3074); low-rate 0.90, 0.25, 0.40, 0.22 (product 0.0198) |
| budget | 36 single-query attempts per world; a chain stops at its first success; no refunds |
| decisions | phased: `replan` once per phase of six attempts, the six go to the first six live chains of the ranking (wrapping when fewer are live), results land at the phase's end. This is how production ranks. A sequential variant ranks before every attempt and is reported beside it |
| worlds | 0 to 1999 for the assertions (the seed set is never changed to make one pass); 0 to 9999 in the benchmark |
| measure | high-rate chains confirmed, of 4; each policy's mean with a 95% interval; paired differences with their standard error |
| prior proxy | a chain's label matches its true class unless its label uniform is below the label error. Pass or fail: Beta(2p, 2(1 - p)) with p the labelled class's product. Stage feedback: Beta(2p_s, 2(1 - p_s)) per stage. No floor on a shape |
| comparators | `legacy` is the real `replan` with default arguments on per-vector results (one attempt is one vector here); `uniform` is round-robin over live chains with a pointer that skips nobody after a removal. Both see pass or fail only and no prior |
| floor | the coverage preference of FR-005 is on for `mean` and `thompson`; the benchmark also runs them without it |

Cases and assertions, phased decisions, worlds 0 to 1999:

| Case | Feedback | Prior | Assertion |
|---|---|---|---|
| A | stage outcomes | flat | `mean` minus `legacy` and `mean` minus `uniform`: the lower end of the 95% interval of the paired difference is above zero. `thompson` is printed |
| B | pass or fail | labels 80% right | `mean` and `thompson` each beat `legacy` and `uniform` by more than 3 standard errors |
| C | pass or fail | flat | `mean` equals `legacy` in every world. `thompson` minus `legacy`: the 95% interval lies inside (-0.10, +0.10), a margin of a tenth of a chain, under 4% of legacy's mean, fixed before the run |
| D | stage outcomes | labels independent of the truth | printed only |
| E | any | any | a second run with a warm tape and the policies in another order gives equal counts per world |
| F | | | known draws: with injected draws, a tied posterior is ordered by the draw, and two seeds may give the same order |

Round 2 reference values for the phased unit simulation over worlds 0 to 9999, paired
difference against `legacy` (standard error): A `mean` +0.081 (0.007), `thompson` +0.040
(0.006); B +0.371 (0.007) and +0.344 (0.007); C `thompson` -0.036 (0.005); D -0.063 (0.008) and
-0.065 (0.007). On worlds 0 to 1999 the reference t values were 5.0 (A, `mean`), 24 and 22 (B).
The implementation's draws differ from the reference run's, so `thompson` in case A (reference t
3.9 on 2,000 worlds, expected near 3) is not asserted there.

A failed assertion is a failed criterion.

## Benchmark suite (`benchmarks/chain_schedule.py`)

Master seed 670; worlds 0 to 9999 for the unit configuration, both decision modes; then 4,000
paired worlds of the larger configuration: 40 chains (10 high-rate, 30 low-rate, the stage rates
above), shuffled, equal impact; 10 phases of 12 single-query attempts, which is 120 attempts for
40 chains, so the coverage preference uses a third of the budget and the rest is the policy's;
fixed eligibility; no budget refunds; identical stop rules for every policy. With 40 attempts
for 40 chains, as first drafted, every policy with the preference gives each chain exactly one
attempt and the counts are identical by construction.

Asserted on the 10,000-world unit run: `thompson` minus `legacy` in case A has a 95% interval
above zero, in both decision modes.

Reported for every policy and policy pair: the mean with its 95% interval, the paired difference
in distinct high-rate chains confirmed and in impact-weighted confirmations with a 95% interval,
coverage (chains that received a measured attempt), attempts used and stop reasons.

Ablations: flat prior; `mean` and `thompson` with the same prior and feedback (to separate the
prior's gain from sampling's); labels 80% right, independent of the truth and 80% wrong;
identical rates on every chain; the coverage preference on and off; unequal rung costs, with
cost counted in queries; a share of attempts unmeasurable, independent of the outcome and then
dependent on it.

Production equivalence: one fixture drives the real `phase_executor` with scripted results for
two phases and checks that the vectors it runs are the ones the simulation's phased model
allocates for the same ranking, including ties and a chain that becomes unavailable. A gain is
cited from the suite only with that fixture passing.

`--only GLOB` picks blocks by name (`unit/phased/A`, `unit/sequential/D`, `larger/phased/A with rung costs`) and
`--worlds N` runs fewer worlds, which asserts nothing. The exit code is 1 when the assertion fails.
Output goes to stdout and, with `--json [PATH]`, to a file; the default path is under the ignored
`ziran_results/scheduler/`. It is the evidence for any proposal to change the default policy,
and the owner's approval of these criteria is recorded before it is used for one.
