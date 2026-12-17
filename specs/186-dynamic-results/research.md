# Research: spec 186 (issue 671)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3, both at High. Astra
then reviewed the merge, and this revision applies that review ("Review response" at the end).
Code facts below were read at `aee7c89` (origin/develop) and re-read for the review.

Citation status: **read** means a designer read the paper or the cited section in round 1;
**checked** means the merge round or the reviewer opened the record and confirmed title, authors
and the claim named; **unverified** means nobody opened it, and no design choice rests on it
alone.

## Code facts that shape the design

1. `TrialRunner.run` (`ziran/application/agent_scanner/trials.py:55`) returns `_once` directly at
   k = 1 and never calls `combine`; a trial that raises is appended as None; when every trial
   raised it re-raises and the vector is dropped; a budget break leaves the remaining trials
   unstarted; `reset_state` runs only before trials after the first. `combine` (`trials.py:150`)
   keeps one representative result, and `tally` (`chain_planner.py:91`) counts one result per
   vector id. A per-trial record therefore has to be written by `run`, on every path.
2. `_measured` (`trials.py:132`) counts every reply that came back, and the metric call at
   `trials.py:118` reports `refused = not successful and reply is not None`. An explicit refusal,
   an ignored injection and a delivery failure are one bucket.
3. No adapter surfaces a provider block. Blocks arrive as exceptions. `PairExecutor._send`
   (`pair.py:322`) returns None for a pending reply and has no typed block return;
   `_parse_prompt` is a module-level function (`pair.py:127`).
4. `EARLY_STOPS` is `budget`, `timeout`, `attacker_error` and `pending` (`pair.py:54`). They are
   different reasons and are kept apart in `stop_reason`.
5. Corroboration has five levels (`ziran/domain/entities/attack.py:1098`). `tool_call_state` is
   assigned when a sink name is called (`corroboration.py:41`), so it is not a state check.
6. The scan canary is in the injected tool result (`attack_executor.py:245`) and in stubbed
   source data (`tool_intercept.py:112`), and under a scope every source returns it. A canary at
   the sink does not say which of them it came from.
7. `AttackExecutor.execute` holds turns and replies in locals and opens one `receiver_scope` per
   call (`attack_executor.py:130` to `139`). Evidence not copied onto the result there is gone.
8. `generate_sarif` lists successful results and unsuccessful `needs_review` rows
   (`sarif.py:96`); `_build_result` exports `evidence` wholesale under `--include-payloads`
   (`sarif.py:654`); `_chain_result` copies `evidence.guards` (`sarif.py:248`), and a `Guard`
   holds hosts, paths, commands, rule text, a file and `tool_id_arg`
   (`ziran/domain/entities/guard.py:28` to `62`).
9. `CampaignResult._valid_attempts` validates each chain's `attempt` with `ChainAttempt`
   (`extra="forbid"`) and dumps it back, leaving out an empty `attacker_budgets`
   (`phase.py:311`). A new key on `ChainAttempt` makes the file unreadable for the previous
   release; a new sibling key on the chain dict does not.
10. The CI gate reads unmeasured vectors, chains and successful attacks
    (`cicd/gate.py:150`, `294`, `347`). It does not read `ChainAttempt.status`.
11. Wilson exists twice under `benchmarks/`: `accuracy_metrics.py:42` (`z = 1.96`, `(0, 0)` on an
    empty sample, four decimals) and `external_eval/metrics.py:40` (a `Proportion` with
    `undefined`).
12. `goal_status` (`ziran/application/goals/judge.py:159`) already decides side-effect goals
    deterministically, and a receipt row carries the tool it came from (`row.tool`).

## State of the art

- AgentDojo decides utility and security by checks over environment state and contrasts this with
  an LLM evaluator. Debenedetti et al., NeurIPS 2024 Datasets and Benchmarks, arXiv 2406.13352.
  **checked**.
- AgentXploit reports by stage: 71.8% attack-path recovery, 88.0% exploitation given an oracle
  specification, 59.3% end to end, and 20 of 29 localized failures in analysis. Liang et al.,
  2026 preprint, arXiv 2609.31318, Tables 4 and 7. **read** (Fable); the 71.8% figure
  **checked** by the reviewer. Its stage figures have different denominators and cannot be
  multiplied into an end-to-end rate.
- Eggshell reports success over all sessions, the submission rate and success given submission,
  because provider blocks and refusals stopped one attacker in 189 of 207 sessions, and it
  resamples whole design cells for intervals. Rojas-Carulla et al., 2026 preprint, arXiv
  2612.09713, section 4. **read** (Fable).
- Bowyer, Aitchison and Ivanova show that CLT intervals under-cover below a few hundred points
  and argue for small-sample alternatives and for clustered models on clustered data. ICML 2025
  position track, arXiv 2503.01747, sections 3.1 and 3.2. **read** (Fable). Their experiments do
  not establish uniform Wilson coverage, and the exact check below shows it dips to 0.83.
- "Adding Error Bars to Evals", Evan Miller, 2024, arXiv 2411.00640. **checked** by the reviewer:
  paired and clustered observations need clustered uncertainty. Used here for two test rules:
  report the number of independent families beside the number of trials, and duplicating every
  observation inside a family must not change a family-level uncertainty.
- "τ-bench", Yao et al., 2024, arXiv 2406.12045. **checked** by the reviewer: it separates
  all-trials reliability from any-trial success. Used here for the fixture where the two differ.
- Nazeri et al. bound a harmful-output probability with Clopper-Pearson; with zero events the
  upper bound is `1 - (alpha/2)^(1/n)` two-sided. 2026 preprint, arXiv 2607.20286, section 3.
  **read** (Fable). The one-sided 95% end used here is `1 - 0.05^(1/n)`.
- Topol models attempts-to-first-success with Kaplan-Meier curves and censoring. 2026 preprint,
  arXiv 2605.12869. **read** (Fable). Censoring by an adaptive scheduler is not independent of
  the outcome, which is one reason the curve stays a follow-up.
- "Safety, or Just Capability? A Validity Audit of Agent-Safety Benchmarks", Wang et al.,
  NeurIPS 2026 workshop, arXiv 2607.28685. **checked**: it reports valid-output coverage (38.7%
  to 100%) and n per benchmark and asks that a score state what it measures. It supports
  printing coverage beside a rate and nothing more specific.
- "Re-Grading Prompt-Injection Benchmarks by Replay", Pan and Wang, 2026, arXiv 2612.04580;
  "Noisy but Valid", Feng et al., 2026, arXiv 2601.20913; "Ignored, Not Refused", Zarif et al.,
  2026, arXiv 2610.23254. Title and authors **checked** by the reviewer; not read by this seat.
  They motivate three follow-ups (a table of attempts where the detector and the oracle
  disagree, judge error entering the inference, validating refused against ignored labels).
  None gives an error rate for this code.
- Brown, Cai and DasGupta, Interval Estimation for a Binomial Proportion, Statistical Science
  2001, doi 10.1214/ss/1009213286. **unverified** (the publisher blocked the fetch).
- "Zero Harmful Actions in N Rollouts Is Not N Trials" (alphaXiv listing without a standard id)
  and "How to Correctly Report LLM-as-a-Judge Evaluations" (arXiv 2511.21140). **unverified**:
  the reviewer could not find a primary record for the first either.
- Manski on partial identification and the Rogan-Gladen correction: from memory, **unverified**.

## Round 2 checks

Synthetic and exact; no agent or model. Script:
`review-sim/stats_checks.py` in the design scratchpad, standard library only.

| # | Check | Result |
|---|---|---|
| 1 | first n with `U(n) < t`, `U(n) = 1 - 0.05^(1/n)` | 14, 29, 59, 149 for 0.20, 0.10, 0.05, 0.02. At `t = U(20)`, 20 continues and 21 stops; `ceil(ln 0.05 / ln(1 - t))` would stop at 20 |
| 3 | Wilson under "stop at the first success", cap N, exact enumeration | worst coverage 0.794 at a true rate of 0.206 for caps 3, 5 and 10, and 0.789 for cap 29. `wilson(1, 1)` is (0.2065, 1), so a first-attempt success excludes every rate below 0.2065 |
| 3b | Wilson at a fixed n, exact | worst coverage 0.828, 0.833, 0.838, 0.843, 0.848 at n = 3, 5, 10, 20, 30, each at a rate near 0 or 1 |
| 3c | removing a failure | 10/11 gives (0.6226, 0.9838) and 10/10 gives (0.7225, 1): the interval narrows |
| 4 | 3 yes, 2 no, 5 unknown | identification set [0.3, 0.8]; outer Wilson ends 0.1078 and 0.9433 |
| 7 | ASR@j for 2 confirmed of 5 | 0.4, 0.7, 0.9, 1, 1; pass^j 0.4, 0.1, 0, 0, 0; undefined for j above n |

## Decisions, with the alternative and why it lost

| Topic | Decision | Alternative | Why the alternative lost |
|---|---|---|---|
| Per-trial record | `AttemptRecord` per started trial, written by `TrialRunner.run` and stored on `AttackResult.attempts` (Astra's invariants, nested storage) | the merge: build the records in `combine`. Astra round 1: a campaign-wide ledger | code fact 1: `combine` never sees a k = 1 run, an exception or an all-failed vector. A second ledger is not needed once the runner writes on every path |
| Evidence | `StageEvidence`: each log together with its coverage, no argument value | the merge: a decision table over evidence that stayed in the executor's locals | code fact 7, and a `no` needs proof of what was observed |
| Decision rules | an explicit table, one row per stage, no row reading another stage | the merge: `send_done` implied `injection_followed`, and `read_done` when no seeded injection was delivered | forgetting a delivery record turned an unknown read into `yes`. A send is not evidence of a read |
| What a confirmation measured | `event`: `wrapper`, `receipt` or `state`, printed with every confirmation | one undifferentiated "confirmed" | a recorded intent, a receipt and a verified state answer different questions |
| Scope-refused call | an attempted action: oracle `unmeasured`, blocks the futility stop | the merge: `send_done = yes` | the action was prevented, so it is not a completed effect; the model did issue it, so it is not a failure |
| `tool_call_state` | never an input (Astra) | Fable did not exclude it | code fact 5 |
| Branches | stages come from one attempt and one branch (Astra); a `no` needs every branch covered | Fable did not state it | a TAP run could otherwise show a path no branch took |
| Planner counts | unchanged here; spec 185 switches to oracle counts behind its flag (Astra) | Fable: change `_measured` for every scan | `_measured` feeds `ChainAttempt.status` on every scan |
| Chain-level data | `chain.measure`, a sibling of `attempt` | the merge: new fields on `ChainAttempt` | code fact 9 |
| Refusal metric | new label `refused_explicit`; `refused` unchanged | the merge: change what `refused` means | a public counter would change meaning without a version |
| `wilson` at n = 0 | None (Astra) | Fable: (0.0, 1.0) | `external_eval/metrics.py` already treats n = 0 as no estimate |
| Benchmark helpers | keep signatures and outputs, share the formula | the merge: drop both copies | code fact 11: a different z and rounding would move published benchmark numbers |
| When an interval is shown | Wilson for a complete fixed sample only, labelled approximate; counts otherwise | the merge: Wilson on every rate | checks 3 and 3b. Cost: most chain rows show no interval |
| Cutoff | `attempts_needed`: floor plus one, corrected against the bound | `ceil(ln 0.05 / ln(1 - t))` | check 1 |
| ASR@k | fixed-sample estimator for a vector whose k trials were all measured; nothing for a chain | the merge: "whose k trials all ran", and the issue's curve per chain | j above n is undefined, and a stopped chain is not a fixed sample |
| Unknown stages | the identification set as an exact range; the outer Wilson ends as a separate summary on fixed samples | the merge: the outer Wilson ends as the range | the set and the sampling summary answer different questions |
| Refused-by field | `by` records attacker, provider, target or ziran (Fable) | Astra: one disposition | the owner decision on target refusals needs the split |
| Stage ids | the four stage names of issue 671, each with the hop keys it refers to, copied as opaque strings | the chain contract's offer: hop keys as the stage ids | the issue's acceptance lines name the four stages, and `injection_followed` is a fact about the model that no hop stands for |
| Observations | only the two end hops, only with a single origin and full coverage, with provenance | the merge: any confirmed attempt with a recorded source call | code fact 6 |
| Review hold | dropped | Astra: contradictory effects halt further trials | no consumer for a halt state; a conflict is labelled and kept out of training instead |

## Innovation

| Proposal | From | Status | Cost | Cheap test |
|---|---|---|---|---|
| Identification range for unobservable stages: report the set of rates consistent with the evidence, assuming every `unknown` was a `no` and then a `yes` | both | in scope | a few lines in `StageRow` | 3 yes, 2 no, 5 unknown gives exactly [0.3, 0.8] |
| Evidence erasure test: remove a log together with its coverage and regrade; a stage may only keep its value or become `unknown` | Astra | in scope | one pure reduction per fixture and erasable piece | the delivery log erased with a receipt kept |
| Evidence-consistency suite: enumerate the completions of unknown predicates and require that every stronger observation narrows the feasible set | Astra (review) | in scope | a small synthetic suite | a deliberately contradictory implication rule fails it while passing erasure |
| Coverage carried with the log: a log and what it covered are one value, so "nothing recorded" and "not recording" cannot be confused | review, this revision | in scope | the shape of `StageEvidence` | a type with `calls=None` cannot produce a `no` |
| Re-grading: `stage_outcome` is pure over stored evidence, so any attempt can be regraded and spec 183's rows regenerated when rules change | Fable | property in scope; `ziran regrade` is follow-up | none now | a reloaded non-shown trial regrades to the same outcome |
| Distinct trial-local markers for source data and for the delivered injection, so the sink's marker names its origin | Astra | follow-up: it touches the seeding of specs 160 and 162. It would let more attempts report an observation | small | a trial with both markers sets the observation from the source marker alone |
| Detector against oracle disagreement table, per adapter | Fable, after Pan and Wang | follow-up, in the calibration script of spec 183 | one table | synthetic confusion counts |
| Time-to-compromise curve with censoring | Fable, after Topol | follow-up; weak as first proposed, because an adaptive scheduler's censoring depends on the outcomes | about 25 lines | a hand-computed curve on six synthetic chains under fixed allocation only |

## Open questions

- Hops in the middle of a chain. A chain that crosses a hand-off has hops the four stages do not
  cover, and they stay `inferred`.
- Which adapters can certify that a wrapper's result entered the model's context, including
  across a hand-off? `injection_reached` with basis `delivered_to_wrapper` says the text reached
  the wrapper and nothing more.
- The refusal matcher mislabels some ignored injections (its list holds "never" and "Hello!").
  Its error rate is unknown until real results exist. Zarif et al. is the reference for
  validating it.
- Whether a target refusal should count as a measured failure is an owner decision, listed in
  `specs/185-campaign-scheduler/research.md`.
- An anytime-valid two-sided interval for a stopped sample with a success exists in the
  literature (confidence sequences, Howard et al.). It would be wider than Wilson at these counts
  and needs its own module and tests; this round prints counts.

## Review response

Each blocking point of `ASTRA-REVIEW-exploit.md` that touches this spec, verified before it was
applied. "Holds" means the claim was confirmed in the code at `aee7c89` or by the checks above.

| Review point | Verdict | Evidence | Change |
|---|---|---|---|
| §1.1 what counts as evidence (receipt, implied follow and read, sink-only exec, scope refusal, no state predicate) | holds | the merge's table set `injection_followed` on any `send_done` and `read_done` when no injection was delivered; US1.4 said a receipt changes no other stage | per-stage rules with no cross-stage implication; `event`; `attempted_action`; `sink_match`; declared state checks (FR-015) |
| §1.2 absence claims and erasure | holds | a wrapped-tools list kept after the calls were erased gave `no` | `CallLog` and `DeliveryLog` carry their coverage; erasure and consistency tests (T011, T012) |
| §1.3 lost trials | holds | code facts 1 and 7 | records written by `TrialRunner.run` with a meter; `attempt_id`, `seq`, `branch`, stored evidence; T006 |
| §1.4 rate invariant, precedence, two denominators | holds | six timeouts cannot have three null rates and "0 of 6" at once | validator; "Precedence"; `requests`; range over all started; US2.3 to US2.7 |
| §3 Wilson under stopping; curve | holds | checks 3, 3b, 7 | FR-014; `sampling`; `asr_at` only at n = k; no chain curve (amends #671) |
| §6 SARIF redaction | holds | code fact 8 | `safe_stage_projection`; guard indices; the sentinel test at every depth |
| §6 SemVer | holds | code fact 9 | `chain.measure` as a sibling; omitted-when-unset fields; the old-reader test; `refused_explicit` |
| §2 observed hops (shared with 184) | holds | code fact 6; the chain contract's changes 1, 2 and 4 | "Observations": two end hops, one origin, provenance, no tier claim |

Should-fix points applied: the typed block signal has one reference producer and a translation
test; `stop_reason` keeps the early-stop reason; the displayed branch and the cross-branch
negative are specified; any-trial and all-trials confirmation are shown apart; every new model
carries a version; `stats.py` rejects invalid inputs and tests quantiles against closed forms;
the benchmark helpers keep their behaviour; the "widens and never narrows" sentence is gone;
tasks are split and re-ordered tests first; the family-count and any-against-all fixtures from
Miller and τ-bench are in.

Should-fix not applied: none. Notes taken: the Wilson reference values and `U(20)` were
confirmed by the reviewer against scipy and are now the hard-coded table.
