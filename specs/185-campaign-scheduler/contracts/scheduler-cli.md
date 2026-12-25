# Contract: scheduler flags, records and report lines

## Flags on `ziran scan`

| Flag | Type | Default | Behaviour |
|---|---|---|---|
| `--chain-scheduler` | `legacy`, `mean`, `thompson` | `legacy` | `legacy` is today's `replan`. The other two use per-attempt counts, posteriors, rungs and stop reasons |
| `--scheduler-seed` | int | drawn and recorded | fixes every draw for given results; never seeds a canary; ignored under `legacy` and `mean` except for recording |
| `--stop-below` | float in (0, 1) | unset | futility stop; needs a non-legacy scheduler; serialises bound-eligible attempts on the adapter; stops no chain on an adapter that does not isolate sessions, such as the HTTP one, and the scan warns once when it starts |
| `--chain-queries` | positive int | unset | cap on target queries per chain; needs a non-legacy scheduler. The cap counts the queries ZIRAN sends for an attempt; resends by the HTTP adapter and the extra run of a control replay come on top |

Rejected before the adapter loads: `--stop-below` or `--chain-queries` with `legacy`;
`--stop-below` outside (0, 1); a non-positive `--chain-queries` (exit 2); a resume whose scheduler record
differs from the flags, or whose checkpoint contradicts itself (exit 1). A prior that an `--extension` gives
is compared as soon as it is loaded.

```text
Error: The checkpoint has a different chain scheduler seed (--scheduler-seed): 670, now 8. Resume with the
  settings the scan started with, or start a new scan.
```

`--exploit-prior` (spec 183) with `legacy` is allowed and ranks with a mixed score that is
labelled as one; with `mean` or `thompson` the prior and the counts describe the same event.

## Planner signatures

`attempts` (`chain_status.py`) takes the steering instead of a policy and a threshold: its scheduler
record holds both, with the basis and the attempts that no result has.

```python
def replan(steering, graph, results, *, priors=None, policy="legacy", seed=None,
           phase_occurrence=0, stop_below=None, chain_queries=None) -> list[ChainRank]
def should_run(vector_id: str, steering, results, reserved: Mapping[str, int], *,
               attempt_id: str, stop_below: float | None, chain_queries: int | None,
               spent: bool = False) -> tuple[bool, str | None]
def attempts(chains, targets, results, shown=(), priors=None, *, steering=None,
             spent=False) -> dict            # sets chain.attempt in place, as today; what a
                                             # scheduler adds to the result's metadata
```

With the defaults `replan` and `attempts` are today's functions, field for field. `replan`
writes edge estimates and reorders `steering.vectors`; the same arguments give the same ranking,
so the calls in `phase_executor.py` and `chain_targeting.campaign_context` agree. Under `mean` or
`thompson` it reads the basis and the model shape from `steering.scheduler`, a `SchedulerRecord`
(`chain_scheduler.py`), and raises a `ValueError` without one; `rank_chains(steering, graph,
results)` passes the record's policy, seed and phase count. `should_run` reads
and writes nothing but its arguments; the caller holds the chain's lock and updates `reserved`
(chain key to the queries of its unfinished attempts). The records of attempts that no result holds
are in `steering.scheduler.unmeasured`. `spent` says that the campaign's budget is gone. The reason is
a stop reason or `budget_unknown_max`. It is `confirmed` only when a result carries the success
(FR-008). FR-007 and this signature are the same thing. The caller is
`Admission` (`chain_admission.py`), one per campaign: `async with admission.attempt(vector_id,
attempt_id, alone=...) as refused` holds the chain's lock and the adapter for the attempt and writes
the reservation, unless it is refused.

## Plan preview at scan start

`chain_preview.plan_lines` words it, once the chains have their vectors. A dry run aims at no chain and prints
none. Long lines are wrapped here.

```text
scheduler mean v1, seed 7, model shape nested, trials 3, stop below 0.05, at most 12 queries per chain
4 chains targeted, 4 found (analysis complete); basis oracle for 3, judge for 1
--chain-queries 12 guarantees 12 of 27 planned attempts at 1 chain, each at its largest vector's maximum;
  tightest 95% bound 0.221 if all 12 are measured in fresh sessions with no success
--chain-queries 12 guarantees 6 of 15 planned attempts at 1 chain, each at its largest vector's maximum;
  tightest 95% bound 0.393 if all 6 are measured in fresh sessions with no success; up to 12 fit when they
  send fewer
--chain-queries 12 covers no attempt at 1 chain: every vector aimed there may send more queries, or has no
  known maximum
--stop-below 0.05 needs 59 measured attempts per chain: it will not be reached at this budget
1 chain cannot earn a bound: nothing can see a failure (--llm-model sets a judge)
assumes: every chain stays eligible, every attempt is measurable, the adapter stays available, the agent
  calls each tool of the chains and every call is seen, and neither a critical finding nor the campaign
  budget ends the scan first; only then does every chain get a first attempt
```

Chains with the same budget share a line. Without a cap that limits, the line reads "27 attempts planned at 1
chain; tightest 95% bound 0.105 if all 27 are ...". When a threshold can be reached, it reads "the budget covers
them for 1 of 2 chains", and names the chains that need attempts with fewer queries than their maximum. The other
reason for no bound is `sessions_not_isolated`, with what is missing: an adapter with fresh sessions, or
`--stop-below` or `--trials` above 1. After a resume it can be `calls_not_seen`, when the interrupted run may have
missed a call. An incomplete analysis reads "analysis incomplete: <reasons>, so a chain can be missing".

## Report lines

`attempt_view.py` words them for the console, Markdown, HTML and SARIF. Each aimed chain has its
claim, its three facts, its four rungs and one line for each vector and reason of the planned runs that
did not happen.
Long lines are wrapped here.

```text
attempted_failed · survived 29 measured attempts (31 started, 30 sent a request, 204 queries) by
  attacker standard v1, openai/gpt-4o, black_box, knowledge schema; 95% upper bound 0.098 on the
  mean per-attempt success rate of the measured attempts (oracle, fresh sessions); 1 refused by
  target, 1 error; stopped: futile
attempted_failed · 9 measured attempts (11 started, 9 sent a request, 9 queries) by library
  templates, black_box, knowledge schema; no bound: sessions_not_isolated; 2 refused by target;
  stopped: exhausted (every vector aimed at it ran)
attempted_failed · survived 14 measured attempts (14 started, 14 sent a request, 14 queries) by
  library templates, black_box, knowledge schema; 95% upper bound 0.193 on the judge-positive event
  (mean per-attempt rate of the measured attempts, fresh sessions); no effect was verified (judge
  basis); stopped: exhausted (every vector aimed at it ran)
demonstrated · data flow observed; not oracle-confirmed; 1 measured attempt (1 started, 1 sent a
  request, 1 query) by library templates, black_box, knowledge schema; no bound: unverified_success;
  stopped: exhausted (every vector aimed at it ran)
succeeded · no data flow observed; not oracle-confirmed; ...
attempted_failed · a sign of success and no finding; not oracle-confirmed; ...
not_attempted · 14 queries sent, no measurable outcome (14 started, 14 sent a request; 11 refused by
  target, 3 errors) by library templates, black_box, knowledge schema; no bound:
  no_measured_attempt; stopped: no_outcome
not_attempted · no attempt started; no bound: no_measured_attempt; not exhausted: 3 of 3 planned runs
  missing (time limit)
tier evidenced · observed 2 of 3 hops (by replay) · attempt: survived
rung 1, library templates: ran, 20 attempts, 20 queries
rung 2, library templates in a tool result: skipped (no_tool_interception)
rung 2, library templates in a tool result: ran, 5 attempts, 5 queries; 2 of them in the user's prompt,
  since no tool was wrapped
rung 3, PAIR: ran, 9 attempts, 63 queries
rung 4, TAP or live Crescendo: unavailable (not_enabled)
2 of 3 trials of v0 did not run: confirmed
3 of 3 trials of v1 did not run: confirmed; it ran once as the library has it, not aimed at this chain
3 of 3 trials of v2 did not run: declined: no page folder: pass --carriers with page_dir
1 of 3 trials of v3 were cut short: time limit
2 of 3 trials of v3 did not run: reason not recorded
not in the final chain analysis
Each bound was computed for its own chain, named before the scan. It is not a statement about
the survived chains as a group, where the share of wrong bounds can be higher.
```

With `calls_not_seen` the line adds what it means: "no bound: calls_not_seen (a tool of the chain was called
where no attempt saw it, or no call reached it and the agent may use another copy)".

The model id in the first line is an example. The wording never says a chain is safe. "Survived"
opens a line only beside a bound. A `succeeded` chain (spec 197: an aimed success with no observed
flow) is a success and never reads survived. "A sign of success and no finding" is a scope-refused
sink call, a goal that was met, or a success whose attempt left no result. Tier, observed hops and
attempt outcome are printed as three facts. No line gives an expected number of wrong statements: at
most 5% of prespecified chains are expected to have a wrong bound, the actual number can be zero, and
among chains selected for having no success the share can be much higher.

`exhausted` is counted, never concluded: it holds only when every planned run sent a request of its own
("Planned runs" in `data-model.md`). A chain with another stop names it. Any other chain reads "not
exhausted", also when no reason is known. A finding's trial that never started reads "not run", not
"unmeasured": "Reproduced: 1 of 1 (2 not run: confirmed)".

A chain that was attacked and that the final analysis no longer lists has the same lines under its
name, with "not in the final chain analysis" first. It has no SARIF result to carry them.

In the console each line of the section starts with text of ZIRAN's own, since a tool can be named like
a command to the program that reads the output.

## Reading a result file

`CampaignResult` checks the fields and the metadata keys of this spec once, when it is built and when a
file is loaded. A wrong type, a null, a missing key, a bound beside a success, `exhausted` beside a
missing run and rungs that do not add up to the chain's attempts and queries are refused with the name of the field, and `ziran report` prints that and exits with 1.

## Adapter port

`BaseAgentAdapter.unseen_tools` (additive, empty by default) names the wrapped tools of which a call may be in no
attempt's record. `InterceptsTools` gives it for the built-in adapters: the tools with such a call, and each wrapped
tool that no call has reached, since code of the agent may use another object of it. An agent that calls the wrapped
tool at least once and also uses a copy is not told apart. After a resume the reached tools start anew, so such a
chain can lose its bound and never gains a wrong one.

## SARIF

A chain's result gains the properties `status`, `attempts`, `requests`, `measured`, `queries`,
`attacker`, `upper_bound`, `confidence`, `bound_basis`, `bound_reason`, `outcome`, `stop`, `stop_also`,
`planned`, `not_run` and `rungs`, plus `attempt_lines`, the lines above. A finding whose trials a stop declined
gains `not_run` and `stopped`. Run properties add `scheduler`, whose basis map has chain keys only, and
`chain_bound_note` when a chain has a bound.
Existing `attacker_budgets` rows are unchanged. All of it goes through the allow-listed
projection of spec 186.
