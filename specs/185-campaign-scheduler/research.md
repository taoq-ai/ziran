# Research: spec 185 (issue 670)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3, both at High. Astra
then reviewed the merge, the chain specs changed their contract after their own review, and this
revision applies both. Code facts were read at `aee7c89` (origin/develop) and re-read for the
review. "Requests to 180-182", "Review response" and "Owner decisions" at the end cover all four
specs (183 to 186).

Citation status: **read** means a designer read the paper or the cited section in round 1;
**checked** means the merge round or the reviewer opened the record and confirmed title, authors
and the claim named; **unverified** means nobody opened it.

## Code facts that shape the design

1. `chain_targeting.plan` keeps only vectors with `tactic == "single"` for chain targets
   (`chain_targeting.py:182`). Escalation to PAIR needs a new binding of attacker-tactic vectors
   to chains. `_render` rewrites prompts and the description and attaches no goal
   (`chain_targeting.py:316`).
2. Chain steering reorders vectors a phase would run anyway (`steer`, `chain_targeting.py:226`).
   A single-shot library vector costs the same aimed or not. Stopping a chain saves budget on
   repeat trials, on attacker rungs (one PAIR vector costs 20 to 34 static ones, `pair.py:3`) and
   on run order under a cost or token cap.
3. `replan` is called before each phase (`phase_executor.py:177`) and in `campaign_context`
   (`chain_targeting.py:246`). Within a phase the order is fixed and vectors run concurrently
   under a semaphore (`phase_executor.py:243`, `344`). `ziran scan` has no seed flag.
4. `replan` writes pooled estimates to the graph and reorders `steering.vectors` in place; its
   severity map has no agent and `ChainRank` has no agent field (`chain_planner.py:34` to `88`).
   `attempts` takes three arguments and sets `chain.attempt` in place.
5. `tally` counts one result per vector (`chain_planner.py:91`), so n in any bound must come from
   spec 186's per-attempt records.
6. `is_pair` is true for `pair`, `tap` and `crescendo_live` (`pair.py:61`).
7. `CampaignCheckpoint` stores results, tested vector ids and chain targets
   (`checkpoint.py:90`). `campaign_steering` replans the remaining phases against a fresh
   discovery and drops a stored target whose vector list is empty (`chain_targeting.py:138` to
   `166`).
8. `ChainAttempt` forbids extra fields and has three statuses
   (`ziran/domain/entities/capability.py:155`); `CampaignResult._valid_attempts` validates and
   re-dumps it, leaving out an empty `attacker_budgets` (`phase.py:311`).
9. `isolates_sessions` describes what `reset_state` does (`adapter.py:132`). `TrialRunner.run`
   resets only before trials after the first (`trials.py:66`), the scanner resets at a phase
   boundary when asked (`scanner.py:394`), and `_once` returns a cache hit in place of a run
   (`trials.py:80`). The HTTP adapter does not declare `isolates_sessions`.
10. The CI gate reads unmeasured vectors, chains and successful attacks (`cicd/gate.py:150`,
    `294`, `347`) and no `ChainAttempt` field.

## State of the art

- Fang et al. compare static-prior ordering, LLM-guided ordering and Thompson sampling over a
  fixed attack library under an attempt budget. Thompson sampling without a prior recovers much
  of a missing prior's value on their hardest model, and results vary by 2 to 8 points across
  query orders. 2026 preprint, arXiv 2610.25897, section 6 and Figure 3. **read** (Fable); its
  0.63 distribution-shift figure **checked** by the reviewer. Their objective is success within
  a few attempts on one target; it does not settle a phase-ranked count of distinct chains.
- AgentVigil, Wang et al., 2025 preprint, arXiv 2505.05849. **checked**: seed selection is
  MCTS-based and uses UCB1 over a mutation tree, within one test. Here the allocation is across
  fixed cases. AgentXploit's exploiter beat it on AgentDojo, 79.2% against 52.7% (arXiv
  2609.31318, Table 6; **read** by Fable).
- Eggshell fixes ten attempts and finds most successes need more than one: pooled success was
  1.2% at one attempt and 5.6% at ten, and it notes that part of the gain may be resampling.
  arXiv 2612.09713, section 4.2. **read** (Fable).
- "The Attacker Moves Second", Nasr et al., 2025 preprint, arXiv 2510.09023. **checked**, with a
  correction to the issue text: the abstract says 12 defenses were bypassed with attack success
  above 90% for most; one, PIGuard, was at 71%. A negative result holds for the attacker and
  budget tried.
- "Scaling Adaptive Prompt Injection Attacks with Agent Swarms", Kurakin et al., Google DeepMind
  technical report, 2026, arXiv 2611.11861. **checked** for title and authors only.
- "STAC: When Innocent Tools Form Dangerous Chains for LLM Agents", Li et al., AWS AI Labs and UC
  Berkeley, 2025 preprint, arXiv 2509.25624. **checked** for title and authors; the issue gives
  the acronym's expansion as the title.
- optstop stops sampling when a credible interval is narrow enough. Pilditch, UK AI Security
  Institute, 2026 preprint, arXiv 2608.14425, appendix A.1. **read** (Fable). That is a
  precision criterion, a different rule from crossing a zero-event bound.
- "A Tutorial on Thompson Sampling", Russo et al., Foundations and Trends in Machine Learning
  2018, arXiv 1707.02038. **checked** for title, authors and venue.
- "Non-stochastic Best Arm Identification and Hyperparameter Optimization" (successive halving),
  Jamieson and Talwalkar, AISTATS 2016, PMLR 51. **checked** on the proceedings page. Early
  elimination can lose coverage for good when observations are scarce, and this spec's objective
  counts distinct confirmed chains, so best-arm guarantees do not transfer.
- "Time-uniform, nonparametric, nonasymptotic confidence sequences", Howard et al., arXiv
  1810.08240. **checked** for title and authors by the merge and the reviewer. It is the setting
  of the stopping argument below: a nonnegative martingale and Ville's inequality give a bound
  that holds at every n at once. The merge said this spec did not need it; with adaptive rungs
  it does.
- Nazeri et al. (arXiv 2607.20286, **read** by Fable) and Bowyer et al. (arXiv 2503.01747,
  **read** by Fable) for exact small-sample bounds at a fixed n.
- Weitzman, "Optimal Search for the Best Alternative", Econometrica 1979; Locatelli, Gutzeit and
  Carpentier 2016 on the thresholding bandit; Chapelle and Li 2011. From memory or from other
  papers' reference lists: **unverified**.

## Simulations

All counts in this section are synthetic. No agent or model was involved.

### What was wrong with the merge-round numbers

The review found, and reading the three scripts in `merge-sim/` confirms:

- one `random.Random` served the shuffle, the labels, the policy's draws and the outcomes, so a
  policy that drew more changed the outcomes it then met, and no comparison was paired;
- `live[t % len(live)]` in the uniform arm skips the chain after one that was just removed;
- `sched_sim_merge.py` hardcodes strength four with a (0.30, 0.05) proxy, while
  `sched_sim_merge2.py` and `sched_sim_merge3.py` floor every shape at 0.5, so an intended
  Beta(1.6, 0.4) became Beta(1.6, 0.5); neither of the last two has a pass-or-fail arm, so the
  merge's "pass or fail, strength 2" rows cannot be traced to a run;
- "sampling loses less in every wrong-prior row" contradicted the table's own strength-8 row
  (1.92 for the mean, 1.89 for sampling);
- "the coverage floor recovers part of the loss at no cost when the prior is right" was not
  measured, and is false (below).

### The corrected run

`review-sim/sched_sim_r2.py` in the design scratchpad; standard library only. Its design is the
one `contracts/simulation.md` now specifies: three separate keyed streams (world, outcome tape,
policy), an outcome that depends on the world, the chain and the chain's local attempt number
only, four stages, no floor on prior shapes, a round-robin that skips nobody, 12 chains (4
high-rate at 0.3074 per attempt, 8 low-rate at 0.0198), 36 attempts, worlds 0 to 9999. The
policy's draws come from one generator per world, apart from the tape; the planner's per-key
draws have the same distribution. Decisions are made once per phase of six attempts, as
`replan` is called, and, for comparison, before every attempt. A self-check asserts that running
the policies in another order gives the same counts.

High-rate chains confirmed, of 4. Mean and 95% half-width per policy; then the paired difference
against legacy with its standard error. Uniform and legacy allocate identically here (both give
the next attempt to the least-failed chain in index order), so one column serves both:
2.811 ± 0.019.

Ranking once per phase (how production ranks), coverage preference on:

| Information given to the policy | `mean` | `thompson` | `mean` - legacy | `thompson` - legacy | `mean` - `thompson` |
|---|---|---|---|---|---|
| A: stage feedback, flat prior | 2.892 ± 0.018 | 2.851 ± 0.019 | +0.081 (0.007) | +0.040 (0.006) | +0.042 (0.007) |
| C: pass or fail, flat prior | 2.811 ± 0.019 | 2.775 ± 0.019 | 0 exactly | -0.036 (0.005) | +0.036 (0.005) |
| B: pass or fail, labels 80% right | 3.182 ± 0.016 | 3.155 ± 0.016 | +0.371 (0.007) | +0.344 (0.007) | +0.027 (0.003) |
| pass or fail, labels independent of the truth | 2.662 ± 0.020 | 2.666 ± 0.019 | -0.149 (0.008) | -0.145 (0.008) | -0.004 (0.005) |
| pass or fail, labels 80% wrong | 1.780 ± 0.020 | 1.948 ± 0.020 | -1.031 (0.010) | -0.863 (0.009) | -0.168 (0.006) |
| stage feedback, stage priors 80% right | 3.219 ± 0.016 | 3.175 ± 0.016 | +0.408 (0.007) | +0.364 (0.007) | +0.043 (0.004) |
| D: stage feedback, labels independent of the truth | 2.748 ± 0.019 | 2.746 ± 0.019 | -0.063 (0.008) | -0.065 (0.007) | +0.002 (0.006) |
| stage feedback, stage priors 80% wrong | 1.829 ± 0.021 | 2.091 ± 0.020 | -0.982 (0.010) | -0.721 (0.009) | -0.262 (0.007) |

Ranking before every attempt, coverage preference on:

| Information | `mean` | `thompson` | `mean` - legacy | `thompson` - legacy | `mean` - `thompson` |
|---|---|---|---|---|---|
| A | 3.016 ± 0.017 | 2.885 ± 0.018 | +0.205 (0.009) | +0.074 (0.007) | +0.131 (0.008) |
| C | 2.811 ± 0.019 | 2.774 ± 0.019 | 0 exactly | -0.037 (0.005) | +0.037 (0.005) |
| B | 3.339 ± 0.015 | 3.327 ± 0.016 | +0.528 (0.010) | +0.516 (0.009) | +0.012 (0.005) |
| pass or fail, labels independent | 2.361 ± 0.019 | 2.476 ± 0.019 | -0.450 (0.010) | -0.335 (0.009) | -0.116 (0.005) |
| pass or fail, labels 80% wrong | 1.617 ± 0.019 | 1.777 ± 0.019 | -1.194 (0.010) | -1.034 (0.009) | -0.160 (0.005) |
| stage, stage priors 80% right | 3.395 ± 0.015 | 3.412 ± 0.015 | +0.584 (0.010) | +0.601 (0.009) | -0.017 (0.005) |
| D | 2.430 ± 0.019 | 2.524 ± 0.019 | -0.381 (0.011) | -0.287 (0.010) | -0.094 (0.006) |
| stage, stage priors 80% wrong | 1.654 ± 0.019 | 1.756 ± 0.020 | -1.157 (0.010) | -1.055 (0.010) | -0.103 (0.004) |

The coverage preference, ranking once per phase (`mean`, then `thompson`):

| Information | preference on | preference off |
|---|---|---|
| B: labels 80% right | 3.182, 3.155 | 3.296, 3.259 |
| labels independent of the truth | 2.662, 2.666 | 2.452, 2.490 |
| labels 80% wrong | 1.780, 1.948 | 0.952, 1.335 |
| A: stage feedback, flat | 2.892, 2.851 | 2.904, 2.812 |

The larger configuration (40 chains, 10 high-rate, 120 attempts in 10 phases of 12; 4,000
worlds; of 10): legacy 6.978 ± 0.047. A: `mean` +0.446 (0.022), `thompson` +0.151 (0.017).
C: `thompson` -0.132 (0.014). B: +1.553 (0.022) and +1.424 (0.022). Labels independent of the
truth, pass or fail: -1.013 (0.026) and -0.770 (0.023). The order of the policies matches the
small configuration where the information is right or absent. With labels independent of the
truth sampling is ahead of the mean here by 0.24 to 0.30, where the small configuration showed a
tie.

What the corrected numbers support:

1. Sampling alone does not beat today's ranking; it is slightly worse (case C, about 6.8
   standard errors). With hidden unequal rates a failure lowers a chain's predictive mean, so
   always trying the least-failed chain is the better allocation, and sampling departs from it
   at random. The reviewer measured the same sign (+0.05 for the balanced baseline, 4.4 standard
   errors) on its own tape.
2. With stage outcomes and no prior, the posterior mean beats today's ranking and beats
   sampling. The gain per world is modest when ranking once per phase (+0.08 of 4, about 3%)
   and larger when ranking before every attempt (+0.20).
3. With a prior that is mostly right, both policies gain 0.34 to 0.37 per phase-ranked world,
   and the mean is ahead of sampling by 0.03. Ranking before every attempt the two are within
   0.02 of each other, and with stage priors sampling is ahead by 0.017.
4. A prior no better than chance costs both policies. With the coverage preference on,
   sampling loses 0.09 to 0.26 chains less than the mean in six of the eight wrong-prior rows;
   when ranking once per phase with labels independent of the truth the two are equal.
5. The coverage preference is insurance with a premium: it costs 0.10 to 0.11 chains per world
   when the prior is right and saves 0.2 when the labels are independent of the truth and 0.6
   to 0.8 when they are mostly wrong.

Limits: two rate configurations of one family; equal impact; single-query attempts and no rung
costs; the prior is idealised (the true class rate behind a noisy label); every attempt is
measurable; the comparator is a surrogate of `replan` with equal impact and index ties. These
are not measurements on an agent, and no default changes on them.

## The stopping argument

A chain's expensive work stops at its first success, so the futility rule only ever applies at
zero successes. For n measured failures the bound is `U(n) = 1 - 0.05^(1/n)`.

At a fixed n with independent attempts of one rate it is the one-sided exact Clopper-Pearson end
at zero. Under fixed `stop_below` and one rate, looking after every failure adds nothing: the
rule fires at one prefix, the first n with `U(n) < stop_below`, and later zero-success events
are nested in it. The cutoff is `floor(ln 0.05 / ln(1 - t)) + 1`; the merge's `ceil` is wrong
when the ratio is an integer (at `t = U(20)` it stops at 20, where the strict comparison needs
21).

Rungs break the "one rate" assumption, and the scheduler chooses rungs from history. The merge
pooled attempts with the inequality of arithmetic and geometric means for fixed, independent
probabilities and then wrote the result as a bound on "the attempts that ran". That step does
not follow: which attempts run, at which rate, depends on what happened before.

The statement that does hold, from the review and checked here:

- Index the chain's bound stream (measured attempts on one basis, fresh sessions, start order)
  by i. Let `p_i` be the conditional probability that attempt i is a positive, given everything
  before its outcome and given that it is measured.
- Let `W_0 = 1`, and `W_i = W_{i-1} / (1 - p_i)` if attempt i is a negative, 0 if it is a
  positive. Then `E[W_i | past] = (1 - p_i) * W_{i-1} / (1 - p_i) = W_{i-1}`: a nonnegative
  martingale. By Ville's inequality the probability that W ever reaches 20 is at most 0.05. A
  step with `p_i = 1` cannot be a negative, so it never divides by zero on a path that occurs.
- On the all-negative path `W_n = 1 / prod(1 - p_i)`. By the inequality of means,
  `prod(1 - p_i) <= (1 - mean(p_1..p_n))^n`. If `mean(p_1..p_n) > U(n)` then that is below
  0.05, so `W_n > 20`.
- Therefore: the probability that there is any n at which the chain has zero successes in n
  measured attempts and `mean(p_1..p_n) > U(n)` is at most 0.05. The statement covers every n
  at once, so it survives any stopping rule, including `futile`, `budget` and the end of the
  scan.

A simulation with history-dependent chances and separate streams for the chances and the
outcomes gave these shares of runs that ever reach the bad event, 200,000 runs each
(`stats_checks.py`, check 2): constant 0.10, 0.047; constant 0.30, 0.041; escalation after 5 and
15 failures (0.02, 0.2, 0.5), 0.024; a random rung per attempt, 0.029; a schedule that raises
the chance just past the bound at every step, 0.030. All are at most 0.05.

What it costs and what it does not give:

- No width is lost: at zero successes the time-uniform bound is the fixed-n bound.
- It bounds the mean of the conditional probabilities of the measured attempts, each at the
  time it ran. It is not a bound on any one rung, and a later rerun with another mix of rungs
  has another mean.
- `p_i` is conditional on being measured. If only failures are observable, 59 measured failures
  are compatible with any real success rate. The bound is about the measured event.
- On the judge basis the event is "the judge said yes". It bounds that, and no real effect.
- It holds for a chain named before the scan. Conditional on having ended with zero successes
  it does not hold, and across m chains the claims are marginal.
- The stream must exist: attempts in sessions that share state, cache replays and mixed bases
  void it. Making it exist costs concurrency: bound-eligible attempts run one at a time on the
  adapter, after a reset, with the cache off.
- Nothing comparable is offered once a chain has a success. A two-sided confidence sequence
  exists for that case and is left out; the report prints counts.

## Decisions, with the alternative and why it lost

| Topic | Decision | Alternative | Why the alternative lost |
|---|---|---|---|
| Policies | `legacy` (default), `mean`, `thompson` behind one flag | the issue and both designs: Thompson sampling only | the corrected run: the mean is at least as good wherever the information is right or absent. `thompson` stays as the hedge against a wrong prior |
| First acceptance criterion | three named information conditions; `mean` asserted in A and C, both policies in B; an equivalence margin for `thompson` in C | the merge: both policies beat legacy by 3 standard errors in A and are within 3 of it in C | on 2,000 worlds `thompson`'s gain in A sits at the threshold (reference t 3.6 to 3.9, expected near 3), and in C it is reliably below legacy (t -6.8 on 10,000 worlds), so both merge assertions were fragile or false |
| Coverage preference | chains with no measured attempt rank first; described as a sort preference | the merge called it a floor that costs nothing when the prior is right | it costs 0.10 when the prior is right, and it guarantees nothing when a chain is unavailable |
| Model shape | one shape per ranking: nested only when every ranked chain has it | the merge: four stages where recording covers the tools, else one end-to-end stage, in one ranking | a flat nested chain has mean 1/16 and a flat end-to-end chain 1/2; mixing them ranks by observability |
| Scheduler state | counts recomputed from records; one small record in the checkpoint (flags, seed, prior digest, phase occurrence, open reservations) | the merge: only the seed. Astra round 1: a plan, a draw table, pending slots and partial rows | a seed cannot reconstruct the policy, the prior, how often a phase ran or what was in flight. A draw table is still not needed: draws are functions of the record |
| Seeding | `random.Random` seeded with a string of seed, policy version, phase occurrence, chain key and stage (both, Fable's form) | one generator advanced in iteration order | a draw must not depend on which other chains exist or on their order |
| Flag name | `--scheduler-seed` (Astra) | `--seed` (Fable) | the seed must never reach canary generation |
| Per-chain cap | `--chain-queries`, with a reservation taken under a lock at admission and charged in full if unresolved | the merge: check the remaining cap at admission, exclude only expensive work | two first attempts can both pass a remaining-cap check, and results alone do not show work in flight |
| Counting unit | attempts for every bound, queries reported beside them (both) | queries as the unit | iterations of one adaptive run are not independent |
| Escalation trigger | three unsubmitted attempts in a row advance the rung (Fable); three in a row without an outcome do too while the chain has no measured attempt | Astra: only a measured negative advances. The first build of T012: three without an outcome at any time | a target that refuses every template would never reach the rung built for that case, and a chain that is never measured would stay first. Ending a measured chain that way costs power: with 30% unmeasured attempts 45% of chains reach the 29 failures that 0.10 needs |
| Errors in a row | count as one while the target answered nothing between them (T013) | a wait and a number of retries per attempt; three errors at any time, as first built | a retry needs a delay and a second budget to choose, and three errors at any time let one outage of three timeouts end every chain it hits. The rule reads only records that exist, and a target that stays away costs what it costs without a scheduler |
| Rung binding | existing attacker-tactic library vectors of the chain's family, rendered, with the goal attached by `plan` | the merge: "the renderer already does this" | code fact 1: `_render` attaches no goal |
| Rung skipping | skip rung 2 only on an empty exposure list with complete coverage; never skip a user-turn rung | the merge: `direct_prompt` and `injection_sources` | the chain contract's change 9 removed both; who may prompt is not a static fact |
| Mixed-rung bound | pooled over the bound stream, by the martingale argument, worded as the mean conditional rate of the measured attempts | the merge: pooled by the inequality of means for independent fixed rates. Astra round 1: per-protocol bounds at 0.05/J | the first does not cover history-dependent rungs. The second needs J times more attempts and an untested rung blocks every stop |
| Session isolation | the stream needs evidence of a reset, exclusive use and no cache replay, per attempt (Astra, extended) | the merge: the adapter's `isolates_sessions` flag | code fact 9: the flag says what a reset does and not that one happened |
| Reply-only targets | a judge-basis bound only where sessions are isolated, labelled as bounding the judge's verdict; otherwise counts | the merge: a judge bound for every reply-only target | the HTTP adapter does not isolate sessions, so the merge's line had no valid denominator |
| Status | `ChainAttempt.status` keeps today's rule under every policy; `outcome` carries the oracle reading | the merge: status follows oracle counts under a non-legacy policy | a public field would change meaning behind a flag, and a judge-only success would have to be called something it is not |
| Concurrency | one expensive vector per chain at a time; with `--stop-below`, bound-eligible attempts alone on the adapter | the merge: other work stays concurrent on the shared adapter | concurrent tasks on one adapter share its session state |
| Family-wise claim | per-chain wording, no count of expected errors | the merge: "about m/20 such statements are wrong" | at most 0.05m are expected wrong among prespecified chains, possibly none, and among selected zero-success rows the share can be much higher |
| Cost-aware score | follow-up | Fable: divide by expected rung cost | no simulation with rung costs exists yet |
| Objective | order by impact-weighted score as the issue says; the suite reports distinct and impact-weighted confirmations | Astra: hold the default until one objective is chosen | the default stays `legacy` anyway |

## Innovation

| Proposal | From | Status | Cost | Cheap test |
|---|---|---|---|---|
| Stage posteriors as the scheduler's information: a chain that fails at the last stage is more promising than one that fails at the first | Fable | in scope, where every ranked chain's stages are observable | the counts spec 186 already records | simulation case A |
| Paired potential outcomes: index synthetic randomness by world, chain and local attempt number, so a policy that changes order cannot change difficulty | Astra | in scope | a keyed generator | case E |
| A time-uniform negative result: a zero-success bound that stays valid when rungs adapt and the scan stops whenever it likes, at no cost in width | review, adopted here | in scope | the stream's definition and one lock | the anytime-validity test (T010) |
| Budget planning from the claim backwards: print before the scan which bound the budget can support, what `--stop-below` needs, and what the figure assumes | Fable | in scope | one function | 12 attempts gives 0.221; 0.05 needs 59 |
| Coverage preference and coverage debt: untried chains first; report how many eligible chains never got a measurable attempt, by tier and adapter | Astra (debt), merge (preference) | preference in scope; the debt table is follow-up | a sort-key term; one counter | the on and off rows of the simulation |
| Cost-aware index, after Weitzman's box-opening problem (unverified citation) | Fable | follow-up, corrected: the cost term must not be `1 / p` with an uncertain p, whose expectation is infinite for the priors used here (spec 183, check 8) | one division and a cost table from `usage.py` | the suite's unequal-cost ablation |
| Sequential chain loop: pick one chain, run one attempt, update, repeat | Fable | follow-up, now with a measured stake: ranking before every attempt gives +0.20 against +0.08 per phase in case A | a new loop in the scanner; gives up within-phase concurrency for chain-aimed vectors | the same simulation, both decision modes |
| Certify instead of confirm: allocate to the chains whose bound is closest to a threshold (thresholding bandit; unverified citation) | Fable | follow-up | one more scoring function | simulation scored by chains classified correctly at the budget |
| Shared-component stage evidence | Fable | follow-up; see spec 183 `research.md` for why a tool name alone is not enough | | |
| Value of an observation in the score: an attempt that could add an observation to a possible chain is worth more than its chance of a confirmation | chain contract | follow-up, restated: an observation informs and promotes nothing, so the value is in what the reader learns, and possible chains are scheduled only on opt-in | one term in the score | the suite with a share of chains marked possible |

## Open questions

- With rung costs and with unmeasurable attempts, does the order of the policies hold? The suite
  has both ablations; nothing is claimed before they run.
- A statistic that detects a wrong prior during a scan is open (spec 183, check 5).
- A bound per rung is cleaner and needs more attempts than most budgets allow.
- Whether confirmation should stop a chain's remaining library-form single-shot vectors is owner
  decision 12.
- A default attacker for a chain with no exposure is this spec's own rule (the library user-turn
  rung). Whether that is the weakest plausible attacker for every such chain is not known.

## Requests to 180-182

This seat did not edit specs 180 to 182. Their "Changes after review" settled most of what the
exploit-side review asked of them. Eight requests remained, and the chain seat answered all
eight (changes 18 to 25 of `specs/182-chain-labels/contracts/chain-finding-interface.md`, and
"Requests from specs 183 to 186" in each of their `research.md`). Specs 183 to 186 now follow
the answers.

| # | To | Request | Answer (contract change) | Followed in |
|---|---|---|---|---|
| R1 | 181 | let an observation say who linked the marker | answered (18): `linked_by` is a required keyword of `mark_observed`; `evidence.observed.by` counts model and harness apart | 184 passes `"harness"`, 186 passes `"model"`; the `replay:` and `attempt:` prefixes are gone |
| R2 | 182 | put the tool on each exposure entry | answered (19): each entry has `node` and `owner` | 185 aims rung 2 from the entry; 186 and 183 read it; no lookup in `evidence.flow` |
| R3 | 182 | publish the source's class and the operator's data tag | answered (20): `evidence.source = {readers_row, integrity_row, data_class, legs}` | 183's `source_class`, `source_integrity`, `source_legs` and `data_class` features |
| R4 | 181 | export `chain_scope` and a serialised, ordered chain key | answered (21): public `chain_key(chain)` and `chain_scope(chain)` in `ziran/domain/entities/capability.py`; also `evidence.chain_key` and `evidence.scope` | 186 dropped its own definition; 183, 184 and 185 key by the public function |
| R5 | 181 | state what `mark_observed` raises and where `blocked` applies | answered (22): `FlowObservationError` (a `ValueError`) with reason `unknown_hop` or `missing_provenance`, nothing else; `outcome="blocked"` on every hop kind | 184 and 186 catch that one type, record `unknown_hop` as `stale_key` and re-raise `missing_provenance` |
| R6 | 180 | confirm sibling keys on a chain dict survive load | answered (23): confirmed and tested for load, dump and the tier split; a SARIF round trip keeps only what each spec writes into SARIF properties | 183, 184 and 186 already write their own SARIF properties (`exploit_prior`, `replay`, `stages`) |
| R7 | 181 | confirm the sink port's name is the argument name | answered (24): it was not; each entry gains `argument`, and `name` stays a JSON pointer | 184 binds by `argument` and sets nested values at `name` |
| R8 | 180 | one migration page for every changed default | answered (25): `docs/migration/chain-tiers.md`, created by spec 180 with a section per spec | 184 fills its default-targeting section; 185 and 186 add theirs |

No request is open.

## Review response

Verdicts on the review's blocking points that concern this spec; the points on specs 183, 184
and 186 are answered in their own `research.md`.

| Review point | Verdict | Evidence | Change |
|---|---|---|---|
| §3 the pooled bound by the inequality of means was overextended to adaptive attempts | holds; a stronger correct statement exists | the derivation above; check 2 | the bound stream; the martingale statement; no bound where the stream is undefined; report wording |
| §5.1 the merge scripts (one stream, the skipped successor, the floored shapes, untraceable rows, a sentence the table contradicts) | holds | the three scripts in `merge-sim/` | a new script with three keyed streams and a paired tape; every table above replaced |
| §5.2 case C is fragile | holds | `thompson` - legacy is -0.036 (0.005) | C asserts `mean` equals legacy and an equivalence margin for `thompson` |
| §5.4 the cap race and work in flight | holds | concurrent tasks under a semaphore (code fact 3) | reservation under a lock, written to the checkpoint; `budget_unknown_max`; T009 |
| §5.5 `isolates_sessions` is not evidence of isolation; cache hits; a judge success becoming a confirmation; mixed bases; simultaneous stops | holds | code fact 9 | `fresh_session` per attempt; FR-016; `judge_positive`; `mixed_basis`; `unverified_success`; stop precedence |
| §2.2 and §8.13 unconditional promotion by `mark_observed` | holds | the chain contract's change 1 | no ladder; three facts printed apart; owner decision 13 changed |
| §2.4 an unpromoted possible chain excluded by T014 while US1 expected an outcome | holds | spec 180 classes an allow-list as restricting | arms follow spec 184's matrix and its two flags |
| §6 SemVer: status changing meaning under a flag, new keys on `ChainAttempt` | holds | code fact 8 | `status` unchanged, `outcome` added; fields omitted when unset; the opt-in wire change flagged |
| release order | holds | | the build order section of each plan |

Should-fix points applied: the strict cutoff formula; the "m/20" sentence removed; the HTTP
quickstart step no longer promises a judge bound; the benchmark has 120 attempts for 40 chains,
stated stage rates, phase boundaries, tie rules, a production-equivalence fixture and tests on
known draws; the scheduler record replaces the lone seed; a changed witness, a repeated phase,
an empty blocked target and a changed configuration on resume are tested; `replan` is no longer
called pure; `ChainRank` gains the agent; one `should_run` signature; the goal is attached by
`plan`; tasks split and tests first; the owner's approval of the criteria is a task.

Should-fix not applied: none of this spec's.

## Owner decisions

Each row is a decision the designs, the merge or the review raised, for specs 183 to 186
together. The specs are written to the recommendation. Astra's verdict and the counter-argument
are given in one line each.

| # | Decision | Recommendation after review | Astra's verdict and the other side | Changes if decided otherwise | Owner |
|---|---|---|---|---|---|
| 1 | Does a target's refusal count as unmeasured? | Kept: unmeasured, as issue 671 says, with who refused recorded, requests counted, and the range over all started attempts printed. Revisit once the refusal matcher's error rate is known | Agrees. Other side: counting a target refusal as a measured failure would let a refusing target earn a "survived" line | 186 FR-006, 185 FR-008 | Owner approved 2026-12-15 |
| 2 | May a packaged default prior ship under G-12? | Kept: no fitted prior in the package; a passing fit grants no permission to publish | Agrees. Other side: a shipped prior would help first-time users, from data the hold covers | 183 standing rules, FR-002 | Owner approved 2026-12-15 |
| 3 | The access label for chain-targeted prompts | Kept: record `knowledge` beside the frozen profile. Refined: values `none`, `names`, `schema`, recorded per attempt as part of the protocol | Agrees, asks for the names-against-schema distinction. Other side: `grey_box` for chain-aimed runs changes a frozen field | 183 reference protocol, 185 `ChainAttempt.attacker` | Owner approved 2026-12-15 |
| 4 | Which scheduler policy is the default? | Changed: `legacy` in this release. The candidate for a later default is `mean` in both information conditions, if the suite confirms the corrected run. `thompson` stays an option for operators who doubt their prior. The merge's split (`mean` without a prior, `thompson` with one) is withdrawn: with a right prior `mean` is ahead by 0.03 per phase-ranked world | Agrees on `legacy`; says a policy split lacks evidence. Other side: `thompson` loses 0.17 to 0.26 less when a prior is mostly wrong | 185 FR-001 | Owner approved 2026-12-15 |
| 5 | Does a soft block (an approval step) skip the campaign for that chain? | Kept, narrowed: yes when the approval is proven to apply to the synthesized call; an approval of uncertain applicability is listed and does not block. The tier never changes | Agrees on that condition. Other side: only hard blocks skip, and an approval only lowers the prior | 184 status rules | Owner approved 2026-12-15 |
| 6 | Should the legacy planner drop refusals and blocks from its counts for every scan? | Kept: not now. Strengthened: `ChainAttempt.status` keeps today's rule under every policy | Agrees; notes the gate has no direct status check. Other side: one counting rule for all scans is simpler to explain | 186 FR-011, 185 FR-010 | Owner approved 2026-12-15 |
| 7 | When does a fitted prior "beat" the baseline, and how many held-out families are enough? | Kept with a number: the interval rule, and at least 20 held-out families, where the rule's false-enablement rate is 2.7% under a symmetric null and 8.5% under a skewed one (30 families: 6.6%) | Agrees on the interval gate; asks for a minimum from null and power simulations and support per framework. Other side: 20 families may be more than the project can collect soon, and then no prior is enabled | 183 FR-010 | Owner approved 2026-12-15 |
| 8 | A `benchmarks` dependency group with scikit-learn and numpy? | Kept: add the group, with a CI job that installs it and the audit naming it | Agrees; notes the audit exports `--all-extras` only. Other side: a hand-written solver and no new group | 183 plan | Owner approved 2026-12-15 |
| 9 | May the replay run the framework's validators and guardrails? | Changed: not by default. Guard evaluation, which runs nothing, is the default. Forced calls are opt-in, in a scope, on an adapter with a tested isolation declaration, under a guard that stops process, socket and file-write events. Whether the `args_schema` acceptance fixture of #669 stands as written is open | Disagreed with the merge (blocking). Other side: forced calls by default catch refusals no declared guard shows | 184 FR-005, FR-009 | Owner approved 2026-12-15 |
| 10 | Family-wise control over the "survived" bounds | Kept: per-chain bounds with one sentence saying so; the sentence about expected wrong statements is removed | Agrees on per-chain scope. Other side: a Bonferroni option for a statement over all chains, at more attempts per chain | 185 report lines | Owner approved 2026-12-15 |
| 11 | Who maintains blinded unflagged control sessions? | Kept: assign with #658; until then the script prints "unidentifiable" | Agrees. Other side: none offered | 183 question 2 | Owner approved 2026-12-15 |
| 12 | Should confirmation stop a chain's remaining library-form single-shot vectors? | Kept, clarified: no; they are library coverage, their costs and outcomes are not charged to the stopped chain, and global limits apply | Agrees for independent library coverage only. Other side: stopping them saves one query each | 185 edge cases | Owner approved 2026-12-15 |
| 13 | What may set a hop to `observed`? | Changed: a replay and an attempt each report only the fact they witnessed (the two end hops), with `linked_by` set to `"harness"` or `"model"`; neither promotes a chain, and hops in between stay inferred. Upstream now requires a provenance and `linked_by`, so the two observers are counted apart | Disagreed with unconditional promotion by both (blocking). Other side: only a model-driven attempt may write `observed` | 184 FR-013, 186 FR-013 | Owner approved 2026-12-15 |
| 14 | Amendments to issue 669: replay moves no tier; forced calls are opt-in; "downgraded" is the static rule's doing; a fourth outcome `unrestricted` | Accept the amendments (`specs/184-marker-replay/research.md`) | Asked for explicit agreement. Other side: keep the issue's wording and let a blocked replay demote, which the chain contract now rules out | 184 spec, SC-001 | Owner approved 2026-12-15 |
| 15 | Issue 671 asks for an ASR@k curve per chain | Withhold it for chains and print the first confirmation; keep the curve for a vector whose fixed sample is complete | Asked for the amendment. Other side: a curve labelled "measured subset" for chains, which invites reading a stopped sample as fixed | 186 FR-014 | Owner approved 2026-12-15 |
| 16 | Where do spec 185's chain fields live? | On `ChainAttempt`, as the issue says, omitted when unset, with the opt-in wire change flagged | Asked that the break be flagged or avoided. Other side: a sibling key keeps every result loadable by the previous release and departs from the issue's wording | 185 FR-010, plan | Owner approved 2026-12-15 |
| 17 | `--stop-below` runs bound-eligible attempts one at a time, after a reset, with the cache off | Accept: it is what makes the bound's stream exist | Required evidence of fresh isolated sessions. Other side: keep concurrency and print counts with no bound | 185 FR-016 | Owner approved 2026-12-15 |

The chain side's own owner decisions are in `specs/180-two-tier-findings/research.md`. Decision
5 above depends on its decision 2. Its decision 5 (specs 180 to 182 ship as a documented
breaking 0.x release) is the release the flagged changes of specs 184 and 185 ride on.

Standing owner rules restated, which need no decision: no new attack payloads; work stays under
spec 171 scope and attestation and spec 172 profiles; benchmark numbers stay git-ignored under
G-12; attack tooling is built on Claude seats only.
