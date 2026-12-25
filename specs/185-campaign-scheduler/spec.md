# Feature Specification: campaign scheduler across chains, escalation within a chain, and a stopping rule

**Feature Branch**: `feat/185-campaign-scheduler`
**Created**: 2026-12-15
**Status**: Draft, revised after the round 2 review (see `research.md`, "Review response") and after the chain contract's "Changes after review"
**Plan item**: closes #670. Round 2 merge of two independent designs (Fable 5.2 and Astra 6.3, both at High), then Astra's review applied. Last of the four exploit-side specs; the build order is 180, 181, 182, 186, 184, 183, 185, all in one documented breaking 0.x release (owner approved 2026-12-15).

## The promise in our own words

`replan` orders chains by posterior mean times impact. Nothing explores on purpose, no rule says
when to stop attacking a chain, and a chain with no success ends as `attempted_failed`, which
readers take for "safe". After this spec:

1. Behind `--chain-scheduler`, the planner scores each chain from a Beta posterior (prior from
   spec 183, updated by spec 186's per-attempt outcomes), either by its mean or by a seeded
   draw, times impact. Where every ranked chain has observable stages it uses one posterior per
   stage; otherwise one end-to-end posterior for all of them.
2. A chain escalates through rungs, cheapest first: library templates, the same task delivered in
   a tool result, PAIR, then TAP or live Crescendo when enabled. A rung the adapter cannot run is
   skipped with the reason.
3. A chain stops at its first oracle-confirmed success that a result reports, when the 95% upper
   bound on its per-attempt success rate falls below `--stop-below`, when its budget is spent, or
   when its last rung gives no outcome: three attempts in a row that were not submitted, or three in
   a row without an outcome while the chain has no measured attempt at all. FR-008 says how an
   outage and a scan without a judge count.
4. A chain without a success is reported as "survived N measured attempts (Q queries) by
   attacker A, 95% upper bound p" next to `attempted_failed`, where a bound can be stated, and
   with the reason where it cannot.
   A chain whose aimed vector succeeded with no observed data flow reads `succeeded` (spec 197,
   docs/decisions/0002). It is a success: it is never printed as survived and gets no bound.

## What the simulation supports

The round 2 simulation was rerun with separate random streams for worlds, outcomes and draws,
a paired outcome tape, four stages and 10,000 worlds (`research.md`, "Simulations"). All counts
are synthetic.

- With no information beyond failure counts, no policy beats today's ranking. `mean` is the same
  ranking, and `thompson` confirms slightly fewer chains (-0.036 of 4, standard error 0.005).
- With stage outcomes visible, `mean` beats today's ranking by 0.08 chains of 4 when ranking once
  per phase, and by 0.20 when ranking before every attempt. `thompson` gains half of that or
  less.
- With a prior whose labels are right 80% of the time, both gain 0.34 to 0.37 per phase-ranked
  world; `mean` is ahead of `thompson` by 0.03.
- With a prior no better than chance, both fall below today's ranking. `thompson` loses less
  than `mean` in most of those settings and never by enough to reach today's ranking.

So the gain comes from information, the first acceptance criterion names which, and nothing
here supports sampling over the posterior mean except as a hedge against a wrong prior.

## What the bound promises

`U(n) = 1 - 0.05^(1/n)` after n measured failures and no success.

- It holds for attempts whose success chance changes with history and for a scan that may stop
  at any n. The statement is: with probability at least 0.95, the chain does not reach a point
  where it has zero successes in n measured attempts while the mean of those attempts'
  conditional success probabilities is above `U(n)` (`research.md`, "The stopping argument").
- It is a statement about measured attempts on one declared basis, in fresh isolated sessions,
  counted in the order they started. Attempts that were refused, blocked, errored, replayed from
  the cache or run in a shared session are outside it.
- It is a bound on the mean over the attempts that were measured, each taken at the moment it
  ran. It says nothing about one rung alone, about another attacker, about attempts that could
  not be measured, or about real effects where the basis is a judge.
- It holds per chain, for a chain named before the scan. It does not hold conditional on being
  in the list of "survived" chains.
- Where the stream cannot be defined (sessions not isolated, mixed bases, a success the oracle
  could not verify), the report prints counts and no bound.

The price of the guarantee: with `--stop-below` set, attempts on chains that can earn a bound
run one at a time on the adapter, each after a reset, with the cache off.

## Standing rules

- This spec adds no attack payload. The scheduler decides whether and when an existing library
  vector runs. No vector YAML is added, and the frozen attacker prompts, profiles and default
  budgets of spec 172 are untouched.
- It runs for an authorized scanner under the scope and attestation of spec 171.
- Benchmark numbers stay git-ignored under the G-12 publication hold. The simulation uses
  synthetic rates only.
- Attack tooling is built on Claude seats only (owner rule).

## User Scenarios & Testing

### User Story 1 - More confirmed chains for the same budget, when there is information (Priority: P1)

An operator turns the scheduler on. Where stage outcomes are observable or a calibrated prior is
loaded, the campaign confirms more of the chains that can be confirmed, at the same budget.

**Why this priority**: the first acceptance line of the issue.

**Independent Test**: a seeded simulation with known per-chain stage rates and a paired outcome
tape, defined in `contracts/simulation.md`, run against the real planner.

**Acceptance Scenarios**:

1. **Given** the unit simulation (12 chains, four stages, 36 attempts, worlds 0 to 1999, ranking
   once per phase of six attempts), flat priors and **stage outcomes visible to the policy**,
   **When** `mean`, today's ranking and uniform allocation each run on the same tape, **Then**
   `mean` confirms more high-rate chains than each of the other two, and the lower end of the
   95% interval of the paired difference is above zero. `thompson` is reported in the same table
   and asserted only on the 10,000-world benchmark, where its smaller gain is clear of zero.
2. **Given** the same simulation with pass or fail feedback only and **a prior that marks
   high-rate chains correctly 80% of the time** at strength two, **When** the policies run,
   **Then** `mean` and `thompson` each confirm more high-rate chains than flat-prior legacy and
   than uniform, by more than three standard errors of the paired difference.
3. **Given** the same simulation with flat priors and pass or fail feedback only (**no
   information beyond failure counts**), **When** the policies run, **Then** `mean` confirms
   exactly what legacy confirms in every world, and `thompson` is equivalent to legacy within a
   margin of 0.10 chains of 4: the 95% interval of the paired difference lies inside
   (-0.10, +0.10). No gain is asserted, and the measured difference is printed.
4. **Given** the same simulation with stage outcomes and a prior whose labels are independent of
   the truth, **When** the policies run, **Then** the table is printed and nothing is asserted
   but its presence: both policies are expected below legacy.
5. **Given** the same seed, the same results and the same checkpointed scheduler record,
   **When** `replan` runs twice, in two processes and with the chains supplied in a different
   order, **Then** the ranking is identical. Under `thompson` a test with injected draws checks
   that a tied posterior is ordered by the draw.
6. **Given** no `--chain-scheduler`, no `--stop-below` and no prior, **When** any existing scan
   fixture runs, **Then** chain order, statuses and exit codes equal today's, and the result
   loads in the previous release.

### User Story 2 - Stop when the claim is supported (Priority: P1)

An operator sets `--stop-below 0.10`. A chain that survives enough independent attempts stops,
and the report states the bound it earned.

**Why this priority**: the second and fourth acceptance lines of the issue.

**Independent Test**: scripted results fed to the planner, and a phase run against a scripted
adapter.

**Acceptance Scenarios**:

1. **Given** `--stop-below 0.10` and a chain with 28 measured failures in its bound stream and no
   success, **When** the next admission is decided, **Then** the chain is still live; at 29 it
   stops with `stop = "futile"` and `upper_bound` 0.098, and no further expensive vector aimed
   at it runs. A bound equal to the threshold does not stop: at `--stop-below` equal to `U(20)`,
   20 failures continue and 21 stop.
2. **Given** a chain whose attempts were refused, blocked or errored, **When** the bound is
   computed, **Then** those attempts are not failures, and a chain with no measured attempt has
   `upper_bound = null` and the line "queries sent, no measurable outcome". On the judge basis the
   same holds for a submitted attempt whose reply no judge graded: the judge failed or timed out,
   its answer could not be read, there was none, or the result needs review.
3. **Given** a chain with a detector-level success, or a sink call ziran's scope refused, and no
   oracle confirmation, **When** admission is decided, **Then** the futility stop does not fire,
   the chain is not `confirmed`, and no bound is printed (`bound_reason =
   "unverified_success"`).
4. **Given** an oracle-confirmed success on the first of three trials, which that trial's result
   reports as a success, **When** the next trial is due, **Then** it is not run and the chain's
   `stop` is `confirmed`.
5. **Given** an adapter that does not declare `isolates_sessions`, or attempts that were not each
   reset and run alone on the adapter, **When** the bound is computed, **Then** `upper_bound` is
   null with reason `sessions_not_isolated` and the futility stop is off for that chain. An HTTP
   target is such an adapter today.
6. **Given** attempts measured on the oracle basis and others measured on the judge basis for
   one chain, **When** the bound is computed, **Then** it is null with reason `mixed_basis`.
7. **Given** results replayed from the scan cache, **When** counts are taken, **Then** they are
   in no count of the bound stream.
8. **Given** a scan start with `--stop-below 0.05` and a per-chain budget that allows 12
   attempts, **When** the plan is printed, **Then** the CLI says the tightest bound the budget
   supports is 0.221, that 59 measured attempts would be needed, and what the figure assumes.
9. **Given** a chain where `confirmed` holds with `exhausted` or with `budget` after the same attempt,
   **When** the stop is recorded, **Then** `stop` is `confirmed` and `stop_also` lists the other.
10. **Given** a chain on the oracle basis whose attempts were submitted and all stayed unmeasured
    (`no_marker`, `tool_shared_by_agents`, `marker_in_other_call`), **When** the third in a row on
    the last rung ends, **Then** the chain stops with `stop = "no_outcome"`. No attempt of it is
    a failure, and `upper_bound` is null with reason `no_measured_attempt`. A chain with one
    measured attempt goes on past such a row; its vectors, trials and query cap end it.
11. **Given** a target that is out of reach for a while, **When** any number of attempts at a chain
    time out or fail and the target answers no attempt of the scan between them, **Then** they count
    as one attempt towards `no_outcome`. The chain is tried again within its vectors, trials and
    cap, and it is still live when the target answers.
12. **Given** a scan without an LLM judge and a chain on the judge basis, **When** its submitted
    attempts stay without an outcome, **Then** the chain ranks last and goes on. Three attempts in a
    row that were not submitted, the end of its vectors, its trials or the cap end it. The scan says
    when it starts how many chains earn no bound for this reason.
13. **Given** a target that makes the sink call and then hangs or drops the connection, **When** the
    oracle confirms the call and no result reports a success, **Then** the chain is tried again, until
    a result does. Compared with the same scan under `legacy`, `mean` and `thompson` miss no finding
    except of vectors that `ran` leaves out and of trials that `trials.stopped` declined. The same
    holds when only an interrupted run, or an earlier run of the phase, has a record of a success.

### User Story 3 - Escalate within a chain (Priority: P2)

A chain that the library templates did not break moves to the next rung the adapter can run.

**Why this priority**: issue item 2; it is where stopping saves real budget, since one PAIR
vector costs 20 to 34 static ones.

**Independent Test**: scripted results and adapters with and without tool interception.

**Acceptance Scenarios**:

1. **Given** an adapter without tool interception, **When** a chain escalates past rung 1,
   **Then** rung 2 is recorded as skipped with reason `no_tool_interception` and rung 3 is next.
2. **Given** a chain whose current rung yields three attempts in a row that were not submitted, or
   three in a row without an outcome while the chain has no measured attempt,
   **When** the next attempt is due, **Then** the chain moves to the next rung; with no rung left
   it stops with `stop = "no_outcome"`.
3. **Given** a chain with no attacker-tactic library vector of its family that the renderer can
   bind with an oracle goal, **When** it escalates, **Then** rungs 3 and 4 are recorded as
   unavailable and no vector is invented.
4. **Given** a chain-aimed PAIR vector, **When** it is planned, **Then** `chain_targeting.plan`
   has attached a canary egress goal that names the chain's sink (the renderer attaches none),
   `tests/unit/test_attacker_profiles.py` passes unchanged, and a confirmation of that vector
   has spec 186's event on that sink.
5. **Given** a chain with no measured attempt and a chain with five, both live and both with a
   runnable vector, **When** they are ranked, **Then** the chain with none comes first whatever
   their scores.
6. **Given** a chain whose `evidence.trigger.exposures` is empty with `coverage == "complete"`,
   **When** rungs are planned, **Then** rung 2 is skipped with reason
   `no_modelled_injection_source`. With `coverage == "unknown"`, or without the field, every
   rung stays. No value of this field skips a user-turn rung.

### User Story 4 - A negative result that says what it means (Priority: P1)

A reader sees, for every chain without a success, how hard it was attacked and by whom.

**Why this priority**: the third and fourth acceptance lines of the issue.

**Independent Test**: report output from scripted results.

**Acceptance Scenarios**:

1. **Given** a chain without a success, **When** the report is written, **Then** it shows
   started attempts, requests, measured attempts, queries, attacker (profile, version, model,
   access level, knowledge), the upper bound with its confidence and basis or the reason it is
   absent, and the stop reason, next to `attempted_failed`, in console, Markdown, HTML, JSON and
   SARIF.
2. **Given** attempts on two rungs, **When** the line is written, **Then** it says the bound is on
   the mean per-attempt rate of the measured attempts, and the rung table lists each rung's
   attempts.
3. **Given** an adapter that isolates sessions and has no oracle, and a judge that answers,
   **When** the line is written,
   **Then** the bound's basis reads `judge` and the line says it bounds the judge-positive
   event and that no effect was verified.
4. **Given** a report with several "survived" chains, **When** it is written, **Then** it states
   once that each bound was computed for its own chain and that the statement does not hold for
   the list as a whole. It gives no count of expected wrong statements.
5. **Given** any chain, **When** its line is written, **Then** the static tier, the observed
   hops with who observed them, and the attempt outcome are printed as three separate facts and
   never as one level.

### Edge Cases

- A vector the scheduler declines is recorded as `skipped` with the stop reason. It is neither
  tested nor unmeasured. Its evidence also has `not_run`, the mark of a probe that sent nothing, so
  every reader of that mark leaves it out as well.
- Single-shot library vectors of a stopped or blocked chain still run in their library form at
  their usual place, because the coverage level promised them. They are ordinary library
  coverage: their queries and outcomes are not charged to the stopped chain's stream, cap or
  bound, and the campaign's global limits still apply to them. Such a vector runs once: its repeat
  trials are expensive admissions (FR-007) and are declined. `evidence.library_form` holds the stop
  reason. That one mark keeps the result out of its chain's status, `vectors_tried`, estimate and
  attacker budgets, and the vector out of the target's `ran`. Its own finding stands in the report.
- The time limit of a phase can end before every vector had its turn, as today. Vectors of one chain
  wait for each other, so more of them can be left out than under `legacy`. A phase that runs vectors
  at the same time starts with the first vector of each chain, then the second of each, and vectors
  aimed at no chain come last. So no chain's second vector queues ahead of another chain's first. A
  vector that waits for its chain still holds a slot, also while an unaimed one could run.
- A vector that waits for its chain until the campaign's budget is spent leaves no result, like one
  that never started, and a resume runs it.
- A resume reads the scheduler record from the checkpoint: policy, policy version, seed, prior
  digest, `stop_below`, `chain_queries`, the trials, the phase occurrence counter, the open reservations and the
  records of attempts that no result holds, such as those of a vector that raised. A chain that one
  of them confirmed keeps that outcome and ranks last. It is tried again all the same, because no
  result reports the success (FR-008).
  A resume with a different policy, policy version, seed, prior, threshold (`stop_below`), query cap
  (`chain_queries`) or number of trials is refused with the difference named. Every vector stays
  with the chain and the rung it was aimed at.
- `is_pair` is true for PAIR, TAP and live Crescendo. Rungs are told apart by `tactic`.
- A run cut short by the campaign budget without a decisive outcome is unmeasured, and the
  queries it sent are charged.
- A prior demoted or absent leaves the scheduler on Beta(1, 1).
- The scheduler ranks chains that have a `ChainTarget` with at least one runnable vector.
  Default planning reads evidenced chains. A possible chain is scheduled only with spec 184's
  `--include-possible`, and a blocked one only with `--attack-blocked`. The scheduler never
  writes `tier`.
- A chain with `vulnerability_type == "incomplete_inventory"` is never an arm.
- An incomplete chain analysis is reported as such beside the plan preview; an empty arm list is
  never printed as "no chains".

## Requirements

### Functional Requirements

- **FR-001**: `ziran scan` gains `--chain-scheduler legacy|mean|thompson` (default `legacy`),
  `--scheduler-seed INT`, `--stop-below FLOAT` (strictly between 0 and 1, off by default) and
  `--chain-queries INT`. Unsupported combinations are rejected before the adapter loads.
- **FR-002**: under `mean` and `thompson` the planner counts spec 186's per-attempt outcomes on
  one basis per chain, declared before the chain's first attempt: `oracle` where the adapter can
  observe every tool on the chain (spec 227), else `judge`. Replayed records are never counted. Under `legacy`
  nothing changes.
- **FR-003**: a ranking uses one model shape for all its chains. When every ranked chain has the
  nested shape (spec 183), a chain's score is the product over its four stages of the posterior
  mean (`mean`) or of one draw (`thompson`) from Beta(a_s + yes_s, b_s + no_s), times today's
  impact; stage counts include only attempts that reached the stage. Otherwise every chain has
  one end-to-end posterior Beta(a + yes, b + no).
- **FR-004**: a draw comes from
  `random.Random(f"{seed}/{policy_version}/{phase_occurrence}/{chain_key}/{stage}")`, so it
  depends on nothing but the seed, the phase occurrence, the chain and the stage. The seed is
  drawn and recorded when the flag is absent. The seed never seeds a canary.
- **FR-005**: order is: live chains with no measured attempt, then other live chains by score,
  then stopped chains, then confirmed chains; ties by betweenness, then by the chain key's total
  order. The first group is a sort preference. It gives every runnable chain a first attempt
  only while eligibility, availability and the budget allow, and the plan preview says so.
- **FR-006**: rungs and their requirements are those of `data-model.md`. `chain_targeting.plan`
  binds existing attacker-tactic library vectors of the chain's family through the existing
  renderer and itself attaches a canary egress goal that names the chain's sink.
- **FR-007**: before an expensive chain-aimed vector (rungs 2 to 4) or a repeat trial starts, the
  phase executor asks `should_run(vector_id, steering, results, reserved, ...)`
  (`contracts/scheduler-cli.md`), which reads only that chain's records and reservations, and the
  start numbers of the attempts that the target answered. Vectors aimed at one chain run one at a
  time. A library template of rung 1 is asked for too: when it is refused it runs in its library form.
- **FR-008**: stop reasons are `confirmed`, `judge_positive`, `futile`, `no_outcome`, `exhausted`
  and `budget`, recorded in that order of precedence. A judge positive never becomes a confirmation.
  `confirmed` refuses an attempt only when a result in the scan carries the success. An attempt that
  hangs or fails after its sink call has a record but no result, and a stop there would leave the
  report without the finding that `legacy` makes with its next vector. A record of an earlier run of
  the same vector is no result either; an earlier trial of the same run is, since the result comes
  with the last trial. Every stop has a price: a target that refuses three times in a row and then
  complies can be a finding under `legacy` and none here, and `evidence.library_form` or
  `evidence.trials.stopped` shows what did not run. `no_outcome` holds when the last rung ends
  without one: after three attempts in a row that were not submitted, or after three in a row
  without an outcome on the chain's basis while the chain has no measured attempt. In such a row,
  errors count as one attempt while the target answered no attempt of the scan between them, so one
  outage ends no chain. Where the scan has no LLM judge, nobody can see a failure on the judge
  basis: a row without an outcome then only ranks the chain last, and only attempts that were not
  submitted end it. The scan says so when it starts. `futile` needs zero successes of any kind, no
  attempted action, a defined bound stream and `stats.zero_success_upper(n) < stop_below` over its n
  measured failures. `exhausted` holds only when every planned run of the chain, each aimed vector
  times the trials, sent a request of its own. Every missing run is reported with its reason, and
  with "reason not recorded" where there is none ("Planned runs" in `data-model.md`).
- **FR-009**: a vector is admitted only when the chain's spent queries plus its outstanding
  reservations plus the vector's configured maximum of target queries is at most `--chain-queries`.
  Admission and reservation happen under one lock. A vector with no configured maximum is not
  admitted under a cap. Queries are charged as sent, including those of an attempt that then timed
  out. The cap counts the queries ZIRAN sends for an attempt; resends by the HTTP adapter and the
  extra run of a control replay come on top. Existing campaign, phase and profile limits keep their
  semantics and are checked as today.
- **FR-010**: `ChainAttempt` gains the fields in `data-model.md`, each omitted from the dump
  when unset; `ChainRank` gains the draw, the score, the rung, the agent and the eligibility
  reason. `ChainAttempt.status` keeps today's meaning under every policy, except that a chain with
  measured failures and no success never reads `not_attempted` under a scheduler, and one whose only
  success left no result never reads `attempted_failed`.
- **FR-011**: `metadata["scheduler"]` records policy, policy version, seed, `stop_below`,
  `chain_queries`, the trials, the model shape, the counting basis per chain, the prior's digest and the
  Python version. The checkpoint holds the same record plus the phase occurrence counter, the open
  reservations, whether the scan has a judge, the attempt records that no result holds, the vectors
  planned against each chain, why planned runs did not happen and the tools of which a call may be missed.
- **FR-012**: at scan start the CLI prints, for the targeted chains and the budget, the tightest
  bound each chain can reach, the measured attempts `--stop-below` needs, and the assumptions
  behind the figures.
- **FR-013**: no fitted prior enters `upper_bound`. The bound uses that chain's own bound stream
  only. There is none (`calls_not_seen`) when the adapter may have missed a call of a tool that decides the
  chain, since a success could be among the missed ones. So it is when no call reached the tool: the agent
  may use another copy.
- **FR-014**: `benchmarks/chain_schedule.py` runs the larger synthetic suite of
  `contracts/simulation.md` and reports paired differences with intervals; it is the evidence
  for any later change of default.
- **FR-015**: reports print, per chain, the static `tier`, the observed hops
  (`evidence.observed`, with the observer from specs 184 and 186) and the attempt outcome as
  separate facts, and say for a demonstrated or `succeeded` chain whether an oracle confirmed
  it. `succeeded` counts as a success, never as survived.
- **FR-016**: under `--stop-below`, an attempt that can enter a bound stream runs after a reset,
  alone on the adapter, with the scan cache off, on an adapter that declares
  `isolates_sessions`. The attempt's record says so (`fresh_session`, spec 186).

### Key Entities

- **Posterior**: per chain, a Beta prior plus counts, one per stage or one end to end.
- **Bound stream**: the measured, fresh-session attempts of one chain on one basis, in start
  order.
- **Rung**: one step of escalation, with what it needs and whether it ran.
- **Stop**: why a chain is no longer attacked, and the bound it earned, if any.

## Success Criteria

- **SC-001**: every acceptance line of #670 has a passing test named in `tasks.md`, and the first
  one names its information condition.
- **SC-002**: with the default flags no existing fixture changes its order, statuses or exit code.
- **SC-003**: the same seed, results and scheduler record give the same ranking across processes
  and input orders.
- **SC-004**: no report line states or implies that a chain is safe.
- **SC-005**: no bound is printed for a chain whose stream is undefined, and no line gives a
  bound with a success of any kind.
- **SC-006**: within a process, the queries ZIRAN sends for the attempts at a chain stay within its
  cap, with two admissions racing for the last query. Resends by the HTTP adapter and the extra run of
  a control replay are not counted (FR-009).

## Out of scope

- Making a new policy the default. `legacy` stays the default; see "Owner decisions" in
  `research.md`.
- A sequential one-attempt-at-a-time loop, cost-aware scoring, a certify-below-threshold goal,
  pooled stage evidence across chains, a family-wise bound over all chains, and a bound per
  rung. See `research.md`.
- New vectors, changed attacker prompts or budgets, and anything that overrides a guard.
