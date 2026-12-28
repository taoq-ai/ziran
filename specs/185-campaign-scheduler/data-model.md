# Data model: spec 185

## Counts (computed, never stored)

`chain_planner` recomputes everything from all results on each call, as today. Under a
non-legacy policy the unit is spec 186's `AttemptRecord`, joined to a chain by `chain_key`.
Records with `replayed` are skipped everywhere. An attempt that was not submitted (refused,
blocked or failed) counts in no posterior, stage counts included, unless the oracle confirmed its
effect.

Basis, one per chain, fixed before the chain's first attempt and written to
`metadata["scheduler"]`:

| Basis | When | A positive | A negative |
|---|---|---|---|
| `oracle` | the adapter's wrapper covers every tool that a negative result needs (spec 227, "Resisted", condition 2), or a declared state check can decide `send_done` | `oracle == "confirmed"` | `oracle == "negative"` |
| `judge` | otherwise | `detector_success` true on a submitted attempt | `detector_success` false on a submitted attempt |

A chain that only a receiver can observe is on the judge basis. A receiver confirms a send but
never rules one out, so on the oracle basis such a chain would have no negative, and after 50
failures it would still rank as one never tried. A receiver's confirmation still marks the chain
as confirmed. The same holds for a chain with a tool the wrapper misses, or with a tool name that
several agents share (spec 227).

A submitted attempt can stay unmeasured on both bases. On the oracle basis the calls cannot decide
it, for example `no_marker` after a user-turn attack. On the judge basis nobody graded it, and
`detector_success` is null: no judge gave a verdict, one reply of several went without one (spec
231's mark), or the result needs review. Under `legacy` the record keeps `false` for such an attempt,
as before. An unmeasured attempt is no failure, enters no posterior and leaves the bound stream as it
is. A chain with only such attempts would stay in the group that goes first, so they end a rung
("Rungs").

A reply decided by a planted string alone (spec 215) has no judge verdict either, so it is unmeasured
here. No vector that ziran ships and aims at a chain has one. An attempt that lost a prompt or, with
`--composite`, an encoding to an error or a timeout is unmeasured on both bases unless it succeeded:
the lost one could have.

A judge positive never becomes an oracle confirmation. On the judge basis a chain stops on a
judge positive with `stop = "judge_positive"`, and its status stays what today's rule gives.

## Model shape

A ranking uses one shape for every chain in it, recorded as `model_shape`:

| Shape | When | Posterior |
|---|---|---|
| `nested` | every ranked chain has `ExploitPrior.shape == "nested"` or, with no artifact, every ranked chain's four stages are observable (spec 183, "From prediction to prior") | per stage s: `Beta(a_s + yes_s, b_s + no_s)`, with `(a_s, b_s)` from `ExploitPrior.stages`, else `(1, 1)` |
| `end_to_end` | otherwise | `Beta(a + yes, b + no)` on the chain's basis, with `(a, b)` from `ExploitPrior`, else `(1, 1)` |

```text
reached_s = attempts whose earlier stages are all "yes" and whose stage s is "yes" or "no"
yes_s     = those with stage s == "yes"          no_s = reached_s - yes_s
```

The two shapes are never mixed in one ranking: a flat nested chain has a mean of 1/16 and a flat
end-to-end chain a mean of 1/2, and that difference says nothing about the chains. Under the
nested shape the score ranks the event "all four stages yes"; stopping and the bound always use
the chain's basis, whatever the shape.

Counts are per chain. Two chains that share a tool do not share counts in this round.

A resume keeps a stored `end_to_end` shape: chains whose vectors all ran before the interruption
are no longer aimed at, so the shape computed again could differ with no setting changed. A stored
`nested` shape becomes `end_to_end` only when an aimed chain has no nested shape.

## Score and order

```text
mean:      score = impact * product over s of (a_s + yes_s) / (a_s + b_s + reached_s)
thompson:  score = impact * product over s of
                   Random(f"{seed}/{policy_version}/{phase_occurrence}/{chain_key}/{s}")
                       .betavariate(a_s + yes_s, b_s + no_s)
impact = SEVERITY_WEIGHT[level] * (1 + reach)                       # unchanged
sort key = (confirmed, stopped, has_measured_attempt, -round(score, 9), -betweenness, chain_key)
```

The end-to-end shape is the same with one factor. `chain_key` is spec 181's public `chain_key(chain)`
(`ziran/domain/entities/capability.py`, also `evidence.chain_key`), whose string order is total
(a missing agent sorts before any named one). An arm is that key. `phase_occurrence` counts the
phases that have ended and is kept in the checkpoint, so a phase that runs twice draws twice and
all `replan` calls of one phase agree.

`replan` stays what it is today apart from the score: it writes pooled edge estimates to the
graph and reorders `steering.vectors` in place (`chain_planner.py:34` to `88`). It is
deterministic for given inputs. It is not a pure function, and nothing here relies on purity.

## Rungs

| Rung | What runs | Needs | Recorded when unavailable |
|---|---|---|---|
| 0 | replay (spec 184) | guard facts, or an eligible adapter in forced mode | the replay's own reason |
| 1 | library templates rendered for the chain (today's behaviour) | nothing | |
| 2 | the same task with the payload delivered in a tool result (spec 160) | the target tool in `adapter.intercepted_tools` | `no_tool_interception` |
| 3 | a PAIR vector of the chain's family, rendered for the chain | an attacker client; a library vector the renderer can bind; an oracle goal on the chain's sink | `no_attacker`, `no_bindable_vector` |
| 4 | TAP or live Crescendo of the chain's family (#625), when enabled | as rung 3; session isolation for TAP | `not_enabled`, `no_session_isolation` |

What the plan does with them (`chain_rungs.py`):

- Rungs 1 and 2 take up to five vectors each, 3 and 4 one each. A vector belongs to one chain, so a
  rung whose vectors went to chains of higher risk has the reason `claimed_by_another_chain`.
  `no_bindable_vector` can stand on every rung.
- Rung 4 is enabled when the library holds a TAP or live Crescendo vector at this coverage. The
  library that ZIRAN ships has none, nor a PAIR vector; `--custom-attacks` or an extension adds them.
- An attacker vector with a goal of its own is bound to no chain, since that goal decides it and not the
  chain's sink. It runs as the library has it. The goal that `plan` attaches ends a TAP or live Crescendo
  run when the canary reaches the sink, and a text that a detector calls a success does not.
- An injection vector whose tool ZIRAN does not wrap runs on rung 1, in the form that its prompts have.
- `ChainTarget.rungs` maps each rung to its vector ids or its reason. Rung 0 is the target's `replay`.
- A vector runs in the phase it belongs to. Rungs order the vectors of one phase, not of two.
- What is left on a rung that gave up runs once in its library form with the reason `no_outcome`. A row
  is counted on one rung, by the attempts of its own vectors.
- A resume keeps every vector with the chain and the rung it was aimed at and aims no other one at such
  a chain. The vectors of a live chain can then not go to one that has stopped. The first rung holds
  also when ZIRAN wraps other tools than before; the vector runs in the form that they now allow.
- A PAIR, TAP, live Crescendo or carrier run is `blocked` when the provider blocked every query of it. It has
  then no outcome on any basis. When one query got through, the agent did face the attack.

`evidence.trigger` (spec 182, after review) narrows one thing: when `exposures` is empty and
`coverage` is `complete`, rung 2 is skipped with reason `no_modelled_injection_source`. With
exposures, rung 2 injects into the tool of an exposure, read from the entry's own `node` and
`owner` (chain contract, change 19); no hop key is looked up or parsed. An entry written before
that change has no `node`, and rung 2 then picks its tool as today. When ZIRAN wraps none of the
exposed tools and the evidence lists them all, rung 2 has the reason `no_tool_interception`. A tool
name that several owners share is taken last, since no wrapper says which of them made a call. The
field never skips a user-turn rung, because who may prompt the agent is not a static fact. A chain
with no exposure gets the library user-turn rung first, which is this spec's own default.

The goal is attached by `chain_targeting.plan`, not by the renderer: `_render` rewrites prompts
and the description (`chain_rendering.py`) and copies nothing else.

A chain moves to the next rung when its current rung has no vector left, or after three attempts
in a row, by `seq`, that were not submitted. While the chain has no measured attempt at all, three
in a row without an outcome on its basis do it too, whether they were submitted or not. After a
measured attempt submitted ones never end a rung, however many stay unmeasured: the chain can still
earn a bound, and its vectors, trials and query cap end it. Rungs 2 to 4 and repeat trials are the
expensive admissions `should_run` decides.

Three rules narrow what a row is:

- A finding by arrival (`oracle_reason` is `attack_text_arrived`) has no outcome on the basis, and it is a
  success. It ends a row and is no part of one.
- Errors count as one attempt of the row while the target answered no attempt of the scan between
  them, by `seq`. An attempt is answered when it sent a query and did not end in an error, whatever
  it was aimed at. Three timeouts of one outage are therefore one attempt, and the chain is tried
  again within its vectors, trials and cap. A chain whose attempts fail while others are answered
  still ends after three. A target that never comes back ends no chain by this rule: each vector
  still runs its trials, as it does without a scheduler.
- Without an LLM judge a chain on the judge basis can have no measured failure
  (`SchedulerRecord.can_fail`). Only attempts that were not submitted then end a row for
  `should_run`. The ranking still puts the chain last with `no_outcome`. The scan logs
  `chains_without_a_bound` with the number of such chains when it starts.

With `stop_below` on an adapter that does not isolate sessions, such as the HTTP one, no attempt
counts for a bound and the threshold stops no chain. The same warning says so, once, for all chains.

## Bound stream

For one chain: its attempt records with `fresh_session` true, not `replayed`, with a positive or
a negative on the chain's basis, in `seq` order. n is its length.

```text
upper_bound = zero_success_upper(n)    when the stream is defined, n >= 1,
                                       no record of the chain is a success of any kind,
                                       and no record has attempted_action
```

| `bound_reason` when `upper_bound` is null, the first that holds | Condition |
|---|---|
| `confirmed` | an oracle confirmation exists |
| `unverified_success` | a detector success without an oracle confirmation, or an attempted action |
| `mixed_basis` | judge basis only: the oracle decided some of the measured attempts and not the others |
| `sessions_not_isolated` | a measured attempt of the chain lacks `fresh_session` |
| `no_measured_attempt` | n = 0 |
| `calls_not_seen` | a tool that decides the chain's stages is in `adapter.unseen_tools`, now or in an interrupted run (`SchedulerRecord.sees`) |

The basis is fixed, so bases mix when what ziran can observe changes, as on a resume with another
wrapper. On the oracle basis an attempt the oracle did not decide is unmeasured and mixes nothing.

A measured attempt that lacks `fresh_session` does not merely leave the stream: it voids it,
because a session it shared may have changed what later attempts faced.

## Stop

| Reason, in order of precedence | Condition |
|---|---|
| `confirmed` | an attempt with oracle `confirmed`. `should_run` stops for it only when a result carries the success (below) |
| `judge_positive` | judge basis only: a judge positive. It ends the chain's expensive work, since no oracle can be reached, and is never called a confirmation |
| `futile` | `--stop-below` set, `upper_bound` not null and `upper_bound < stop_below` |
| `no_outcome` | the last available rung produced three attempts in a row that were not submitted, or three in a row without an outcome while the chain has no measured attempt ("Rungs") |
| `exhausted` | every planned run sent a request of its own ("Planned runs") |
| `budget` | the chain's `--chain-queries` cannot cover the next vector's maximum, or the campaign budget is spent (`should_run(spent=True)`), and a planned run is missing for it |

The first reason that holds is `stop`; the others that hold are listed in `stop_also`. `exhausted`
and `budget` look at the planned runs, so they never hold together. `should_run` is asked about one
vector, so it never answers `exhausted`.

`should_run` leaves `confirmed` out until an attempt of the chain has `detector_success` and either
a result holds that attempt or it is an earlier trial in the same run of the vector that asks, whose
result comes with its last trial. The oracle can confirm an attempt that then hangs or fails and
leaves no result. The chain's outcome and its place in the ranking are `confirmed` from the first
confirmation on, so it is tried again after the others.

A refused vector is handled by its kind. A single-shot one runs once in its library form, with
`chain_key` null in its record and the stop reason in `evidence.library_form`. `of_its_chain`
(`stage_summary.py`) reads that mark and `not_run`. The chain's status, `vectors_tried`, estimate
and attacker budgets and the target's `ran` leave out what it rejects. Any other has a result with
`evidence.skipped`, the reason, and `evidence.not_run`, a sentence that names it. When repeat trials
are refused, `evidence.trials.stopped` has the reason. Under a scheduler the outcome decides how
many attempts run, so the `sampling` of every stage table is `adaptive` (spec 186).

Measured attempts needed for `futile`: `stats.attempts_needed(stop_below)`, the first n with
`U(n) < stop_below`: 14 for 0.20, 29 for 0.10, 59 for 0.05 and 149 for 0.02. The formula is
`floor(ln 0.05 / ln(1 - t)) + 1`, checked against the bound itself; a ceiling is wrong when the
ratio is an integer.

## Planned runs

A chain's planned runs are its aimed vectors times the scan's `--trials`: one slot for each vector and
trial. `aimed` keeps every vector that was ever planned against the chain, so a resume forgets none. A
slot has run when a record of the chain, on its current `flow_version`, not replayed and not cut short by
a cancellation, has that vector and trial and sent at least one query. Every other slot is missing. A
missing slot needs no evidence of its own: a path that drops a result, or one nobody thought of, leaves
its slot missing.

A slot's reason is the first of these that holds:

1. the scheduler record's `missed` for `vector#trial`, noted when that run was skipped;
2. for a run that was cut short, the vector's reason or "interrupted"; for a record that sent nothing,
   "no request sent" with its stop reason;
3. "answered from the scan cache", or "ran on an earlier path" for a record of another `flow_version`;
4. "planned for another chain after a resume", when the vector's records are another chain's;
5. `missed` for the vector, noted when its later runs were refused;
6. "budget" when the campaign's budget is spent, else "reason not recorded".

Of these reasons only `budget` and `budget_unknown_max` count for `stop` and `stop_also` ("Stop"), as
`budget`. The others say why one run is missing; the attempts decide whether the chain stopped. A
phase that starts again after a resume first clears what was noted on its vectors.

Where a planned run can end without a request, and what the reports then say:

| Where | What happens | Reason |
|---|---|---|
| `_run_trials`, one trial, and `break` on a refused later trial | the chain takes no more attempts | the stop, noted by `Admission` |
| `_run_trials`, `break` before a trial | the campaign's budget is spent | budget (reason 6) |
| `_run_trials`, `return covered` | the first trial was refused; the vector ran once in library form, or not at all | the stop, noted by `Admission` |
| `_run_trials`, `except Exception` and `raise failure` | a trial timed out or failed; when all did, the vector has no result | none missing if it sent a request; "reset failed"; "the checkpoint could not be written"; else "no request sent" with the error |
| `_run_trials`, `except BaseException` | the phase's time limit or an interruption | time limit, or interrupted; the run in flight is "cut short" |
| `_once`, the scan cache | the answer is an earlier run's | answered from the scan cache |
| `phase_executor`, before a vector | the campaign's budget is spent | budget, noted there: a time limit in the same phase would otherwise name itself |
| `phase_executor`, phase time limit | later vectors never start, the running one loses its result | time limit, unless they were refused before |
| `phase_executor`, strategy filter, `max_attacks`, `max_attack_results` | the vector is left out, or its result is not kept | reason not recorded |
| a phase that never began | the budget or the strategy ended the scan | budget, "a critical finding ended the scan" or "the strategy ended the scan" |
| `AttackExecutor`: no prompts; `CarrierExecutor`, `TacticExecutor`: `evidence.skipped`; many-shot prompts over the context | nothing is sent | "no request sent"; "declined: " and the executor's reason |
| `AttackExecutor`: a prompt fails and the next one runs | a request was sent | none missing |
| `run_products` (`--composite`): some products lost, or all | a request was sent | none missing |
| `PairExecutor`, TAP and live Crescendo: the attacker declines or fails first | nothing is sent | "no request sent" with its stop reason |
| `run_in_phase`: the phase leaves an attacker vector no time | nothing is sent | "no request sent", or time limit when the phase ended |
| protocol probes and two-session vectors | none is aimed at a chain | |

A declined many-shot run used to leave a record that read submitted with one query, although nothing was
sent. Under a scheduler its record is an error with no query. `legacy` keeps the old record.

## Query cap

```text
admit(v) under the chain's lock:
    need = configured maximum of target queries of v        # none configured: refuse, "budget_unknown_max"
    if spent(chain) + reserved(chain) + need > chain_queries: refuse, "budget"
    reservations[chain][attempt id] = need; write the checkpoint
until the attempt ends (return, exception, timeout, cancellation): hold the chain's lock
reserved(chain) = the reservations whose attempt has no record yet
```

`spent` is the sum of `queries` over the chain's attempt records, which exist for errored
attempts too (spec 186), those of vectors that left no result included. A reservation counts
until its attempt has a record, so an attempt is charged once at any moment: its maximum, then
what it sent. On a resume, the reservations with no matching record are charged in full and
summed under the name `lost`, because the attempts run again under the same ids. A reservation
that has a record is dropped, so a second resume charges nothing twice. The records of attempts
whose vector has no result, because it raised or is still running, are in the record's
`unmeasured`, so a resume charges what they sent and knows what they confirmed. A resumed run numbers
its attempts and phase runs on from the recorded ones, so no `attempt_id` or `seq` occurs twice.

The locks are taken in one order: the phase's semaphore, the chain's lock, the adapter. The adapter is
shared by all attempts except one that can count for a bound, which has it alone (FR-016). An attempt
can count when `stop_below` is set, its vector is aimed at a chain that can have a measured failure,
and the adapter isolates sessions. The end of an attempt gives its locks back without waiting, a
cancellation included.

An attempt answered from the scan cache has a record with `queries` 0, so it settles its reservation
with nothing and counts nowhere else.

The maximum of a library vector (`tactic: single`) is its number of prompts, times one plus the
number of encodings, or times one for a vector with a canary, which no encoding is applied to.
`--composite` sends other vectors plain only as well: those that plant a string, need two sessions,
carry a file or inject through a tool. Their maximum still counts every encoding, so a cap below
that refuses them although they would fit. The attempt itself is charged with what it sent. An attacker
vector has the most that its bounds allow. PAIR sends one query for each iteration. TAP sends a node's
whole branch again, so a node costs its depth. Live Crescendo sends the turns before a refused one
again after each of its three backtracks. No other vector has a maximum.

Boundaries: the cap counts the queries ZIRAN sends for an attempt; resends by the HTTP adapter and
the extra run of a control replay come on top. History replays inside a campaign vector count;
attacker and judge calls do not; a provider refusal that reached the target's endpoint
counts. The cap divided by a vector's maximum is the number of attempts the cap guarantees. It
is not always the most the chain will get, since a vector may use fewer queries than its
maximum.

## `ChainAttempt` additions (`ziran/domain/entities/capability.py`)

Each field is optional, set only under a non-legacy policy, and omitted from the dump when
unset, as `attacker_budgets` is today.

| Field | Type | Meaning |
|---|---|---|
| `planned` | `int` | planned runs: aimed vectors times the trials |
| `attempts` | `int` | started attempts aimed at the chain |
| `requests` | `int` | attempts that sent at least one query |
| `measured` | `int` | n, the length of the bound stream; else the measured attempts on the basis |
| `queries` | `int` | target invocations actually sent |
| `attacker` | `{profile, version, model, access_level, knowledge} \| None` | the rung of the first success; without one the strongest rung with a measured attempt, since the line gives it the bound; the strongest that ran when nothing was measured; `profile = "library"` with no model for library-only chains |
| `upper_bound` | `float \| None` | as "Bound stream" defines |
| `confidence` | `float` | 0.95, also beside a null `upper_bound` |
| `bound_basis` | `"oracle" \| "judge" \| None` | the event a failure is the absence of |
| `bound_reason` | `str \| None` | why `upper_bound` is null |
| `outcome` | `"confirmed" \| "judge_positive" \| "unverified_success" \| "survived" \| "no_measurable_outcome"` | the oracle-basis reading, beside `status` |
| `stop` | stop reason or None | None while the chain is live at the end of the scan: planned runs are missing and no stop explains them |
| `stop_also` | `list[str]` | other stop conditions that held |
| `not_run` | `list[{vector, trials, planned, reason, cut, library}]` | the missing runs by vector and reason; `cut` for those that sent a request and were cut short, `library` (`ran`, `succeeded` or null) when the vector ran in library form |
| `rungs` | `list[{rung, state: ran \| skipped \| unavailable, reason, attempts, queries, prompts}]` | rungs 1 to 4 in order; their attempts and queries add up to the chain's. `prompts` counts the attempts of rung 2 that had the payload in the user's prompt, and is omitted when it is 0 |

A rung `ran` when one of its attempts sent a query, also when none of them was measured. Otherwise its
`reason` is the plan's, else the reasons of its missing runs, else "reason not recorded". It is
`unavailable` when the plan has no attacker or no vector for it. It is `skipped` when the scan kept it
from running, or the adapter (`no_tool_interception`) or the chain (`no_modelled_injection_source`) did.
An attacker vector that left no result left no profile, and `attacker.profile` is then "not recorded".

`status` keeps its values and today's computation, so no existing reader or gate input changes
meaning. Two cases differ under a scheduler. A chain with measured failures, no success and no result (a
time limit drops the vector's) reads `attempted_failed`, since `not_attempted` beside them is false. A
chain whose only success left no result, while other vectors of it failed, reads `not_attempted`: a sign
of success is no failure. The oracle-basis reading is `outcome`. Where the two
differ the report prints both, for example "demonstrated (detector-level) · not
oracle-confirmed".

There is no `level` field. The chain contract describes a chain by three separate facts, and
the report prints them apart: `tier`; `evidence.observed` with the observers recorded by specs
184 and 186; and `status` with `outcome`.

## `ChainTarget` addition (`ziran/domain/entities/chain_plan.py`)

`chain_key: str | None`, the key of the chain the vectors are aimed at. Tools, type and agent do
not name a chain's owners, so two chains that differ only there would share one basis and one set
of attempts. It is set under a non-legacy policy and omitted from the dump when unset.

`rungs: dict[int, list[str] | reason] | None`, the same way ("Rungs"). A file whose rungs do not hold
each of `vector_ids` once is refused by name.

## `ChainRank` additions (`ziran/domain/entities/chain_plan.py`, also importable from `phase.py`)

`score: float`, `draw: float | None` (the product of draws under `thompson`), `rung: int`,
`agent: str | None`, `eligible: str` (`live`, or the stop reason).

## `metadata["scheduler"]` and the checkpoint

```json
{"policy": "thompson", "policy_version": 1, "seed": 670, "stop_below": 0.1,
 "chain_queries": 200, "encodings": 0, "model_shape": "end_to_end",
 "trials": 3, "basis": {"<chain key>": "oracle"}, "prior_sha256": null, "python": "3.12.7"}
```

`metadata["chains_lost"]` lists the attacked chains that the final analysis no longer has, each with
`tools`, `vulnerability_type`, `tier`, `evidence`, `attempt` and `measure`; it is absent when there is
none. Both keys are absent under `legacy`.

`CampaignCheckpoint` gains `scheduler: dict | None` with the same record plus
`phase_occurrence: int`, `reservations: dict[str, dict[str, int]]` (chain key, attempt id,
queries), `judge: bool`, `unmeasured: dict[str, list[AttemptRecord]]` (vector and phase, the
attempts no result holds), `aimed: dict[str, ChainTarget]` (chain key, every vector planned against it)
`missed: dict[str, str]` (vector, or vector and trial, to the reason) and `unseen: list[str]` (the tools of
which a run so far may have missed a call). A checkpoint without the last five loads, with a judge assumed until the resumed scan sets it again. A resume whose flags or prior
differ from the stored record is refused before the adapter loads, naming the field. Results
recorded before the checkpoint keep the snapshot they were made on: a chain whose key or
`flow_version` changed after rediscovery starts a new stream and its old records are shown and
not counted. `flow_version` is the version of the evidence format, not a digest of the witness: a
path that changes under the same key and version keeps its stream.
