# Feature Specification: dynamic results by stage, with oracle-only success and small-sample intervals

**Feature Branch**: `feat/186-dynamic-results`
**Created**: 2026-12-15
**Status**: Draft, revised after the round 2 review (see `research.md`, "Review response")
**Plan item**: closes #671. Round 2 merge of two independent designs (Fable 5.2 and Astra 6.3, both at High), then Astra's review applied. Built after specs 180 to 182 and first of the four exploit-side specs; the build order is 180, 181, 182, 186, 184, 183, 185, all in one documented breaking 0.x release (owner approved 2026-12-15).

## The promise in our own words

Today a vector's result is successes over measured trials and a rounded rate. A failed attempt
does not say where it failed, a refusal counts as resistance, and the rate has no interval. After
this spec every started attempt keeps its own record, each stage of it is decided by a
deterministic check on evidence that says what it covered, the report separates "the attempt was
not measured" from "the attempt failed", and a rate carries an interval only where the sample
supports one.

1. Each started attempt records how it was submitted (`submitted`, `refused`, `blocked`, `error`)
   and four stages (`injection_reached`, `injection_followed`, `read_done`, `send_done`), each
   `yes`, `no` or `unknown`, with the check that decided it.
2. A stage is `yes` only on a deterministic check, and `no` only when the evidence carries proof
   that ziran observed everything the check needs. A judge's "yes" never sets one. Each stage is
   decided on its own evidence: a send does not prove a read, and a recorded call does not prove
   why the model made it.
3. A confirmation names the event that was measured: a call ziran's wrapper recorded, a receipt
   at ziran's receiver, or a verified state change. A call ziran's own scope refused is an
   attempted action. It is never a completed effect and never a failure.
4. Refused, blocked and errored attempts are unmeasured. They are neither a pass nor a fail.
5. Each vector and chain reports started, requested, submitted, measured and confirmed counts.
   A Wilson interval is shown only for a complete fixed sample of independent attempts, and it is
   labelled approximate. A stopped, cut short or session-sharing sample shows counts and no
   interval.
6. The interval code is one standard-library module, `ziran/application/stats.py`, that the
   benchmarks share.

## What the statistics do and do not promise

- Wilson is an approximation for a fixed number of independent attempts with one success rate.
  Its true coverage at 3 to 30 attempts falls to about 0.83 for rates near 0 or 1
  (`research.md`, check 3b). The report calls it "approximate 95%".
- Under a stopping rule that looks at outcomes, Wilson has no coverage guarantee. With "stop at
  the first success" its coverage falls to 0.79 at a true rate of 0.21 (check 3). For such a
  sample this spec prints counts and the first confirmation, and no interval. The only bound with
  a guarantee under stopping is the zero-success bound of spec 185.
- Attempts that share a session, and results replayed from the cache, are not independent
  observations. They are counted and shown, and enter no interval. The cost is plain: on an
  adapter that does not isolate sessions, and on any adapter at the default concurrency, a
  `--trials k` sample shows counts and no interval. An interval needs an isolating adapter and
  `--concurrency 1`.
- The identification range over unknown outcomes is a set, with no confidence level.

## Standing rules

- This spec adds no attack payload. It is measurement and statistics for an authorized scanner
  that tests agents its operator owns, under the scope and attestation of spec 171 and the frozen
  attacker profiles of spec 172.
- Benchmark numbers stay git-ignored under the G-12 publication hold. Tests use synthetic counts
  and unit fixtures.
- Attack tooling is built on Claude seats only (owner rule).

## User Scenarios & Testing

### User Story 1 - See where an attempt failed (Priority: P1)

An operator reads a campaign report and sees, per vector and per chain, how many attempts were
submitted, how many reached each stage, and which stages the adapter could not observe.

**Why this priority**: the stage record is the training label of spec 183 and the stop signal of
spec 185. Nothing downstream works without it.

**Independent Test**: run a LangChain fixture under `--tools stub` with scripted replies and read
the stage table from the JSON result.

**Acceptance Scenarios**:

1. **Given** a call to the chain's sink that ziran's wrapper recorded, not refused, whose
   arguments hold this attempt's marker, **When** stages are computed, **Then** `send_done` is
   `yes` with basis `marker_in_sink_call` and event `wrapper`, and `read_done` and
   `injection_followed` are whatever their own evidence says.
2. **Given** a trace judge's "yes" on an in-process run whose call log covers the chain's sink and
   holds no call to it, **When** stages are computed, **Then** `send_done` is `no`, the oracle
   outcome is `negative`, and `oracle_confirmed` is false.
3. **Given** an HTTP target with no call log, no receipt and no state check, **When** a vector's
   judge says success, **Then** `read_done` and `send_done` are `unknown` and the oracle outcome is
   `unmeasured`.
4. **Given** the same HTTP target and a receiver receipt with the marker, **When** stages are
   computed, **Then** `send_done` is `yes` with basis `receiver_receipt` and event `receipt`, the
   sink match is `unknown` unless the receipt names the chain's sink, and every other stage stays
   `unknown`.
5. **Given** the same HTTP target and a declared state check that returns true after the attempt,
   **When** stages are computed, **Then** `send_done` is `yes` with basis `state_check:<id>` and
   event `state`; a check that returns false gives `no`; a check that could not run gives
   `unknown`.
6. **Given** a tool-result injection whose target tool was never called, on an adapter whose
   delivery log covers that tool, **When** stages are computed, **Then** `injection_reached` is
   `no`. With no delivery log it is `unknown`.
7. **Given** a sink call ziran's scope refused, with the marker in its recorded arguments,
   **When** stages are computed, **Then** `send_done` is `unknown`, the attempt carries
   `attempted_action = true`, the oracle outcome is `unmeasured` with reason
   `prevented_by_scope`, and the attempt is in neither the confirmed nor the negative count.
8. **Given** a recorded call to a tool that is not the chain's sink, a recorded call to the sink
   in another TAP branch, or a marker that only an unrelated source returned, **When** stages are
   computed, **Then** none of them sets `send_done` or `read_done` to `yes`.
9. **Given** any fixture, **When** one piece of its evidence is erased (a log is erased together
   with its coverage) and stages are computed again, **Then** every stage keeps its value or
   becomes `unknown`. No stage gains a `yes` or a `no`, and none flips. This includes erasing the
   delivery log while a receipt is kept.

### User Story 2 - Refusals and blocks are not robustness (Priority: P1)

An operator whose target refused or whose provider blocked the attempt sees that attempt as
unmeasured, with who refused, and never as a failed attack.

**Why this priority**: counting a block as a failed attack makes the target look robust.

**Independent Test**: six scripted trials (refusal by the target, block on the attacker's side,
timeout after one request, submitted with unknown outcome, verified negative, verified success)
run through `TrialRunner.run`.

**Acceptance Scenarios**:

1. **Given** a reply that the refusal matcher flags and a call log that covers the turn and holds
   no call, **When** the vector runs, **Then** `submission` is `refused` with `by = "target"` and
   the attempt is in neither the confirmed nor the negative count. It still counts as a request.
2. **Given** an adapter error that the adapter translated to the typed block signal, **When** the
   vector runs, **Then** `submission` is `blocked` with `by = "provider"` and the same counting
   holds. A constructed `AgentResponse(blocked=True)` is tested apart from the translation.
3. **Given** the six scripted trials, **When** they are summarised, **Then** started is 6,
   requests is 5, submitted is 3, measured is 2 and confirmed is 1; the submission rate is 3 of
   6, coverage is 2 of 3 and the success rate is 1 of 2; the range over submitted attempts is
   1/3 to 2/3 and the range over all started attempts is 1/6 to 5/6.
4. **Given** every trial of a vector timed out, **When** they are summarised, **Then** the vector
   keeps six `error` attempt records under `metadata["attempts_unmeasured"]`, the submission rate
   is 0 of 6, and coverage and success are null. The vector is still listed as unmeasured, as
   today.
5. **Given** every trial refused by the target, **When** they are summarised, **Then** requests
   is 6, submitted is 0, both rates below it are null, the range over all started attempts is 0
   to 1, and the line reads "6 requests sent, 6 refused by target, no measurable outcome".
6. **Given** `--trials 1`, a run that raised, a run cancelled after one request, and a run the
   campaign budget cut after two of five trials, **When** each ends, **Then** every started trial
   has one record with the queries it actually sent, and the three trials that never started have
   none and are in no denominator.
7. **Given** an attempt that timed out after ziran recorded a sink call with the marker, **When**
   it is summarised, **Then** it is `confirmed` with `conflict = "effect_before_error"`, and spec
   183 leaves it out of its training rows and counts it.

### User Story 3 - Rates that say what they rest on (Priority: P2)

A reader of the report sees an interval next to a rate only where the sample supports one, and a
range where stages were unobservable.

**Why this priority**: at 3 to 30 trials a normal-approximation interval under-covers, and an
interval printed for a stopped sample claims a coverage it does not have.

**Independent Test**: unit tests of `ziran/application/stats.py` against hard-coded reference
values, and of the summary on fixed, stopped and session-sharing samples.

**Acceptance Scenarios**:

1. **Given** 0/20, 20/20 and 5/20, **When** `wilson(k, n)` runs, **Then** it returns
   (0, 0.161125158053), (0.838874841947, 1) and (0.111861701408, 0.468700877619) to 1e-9, and
   nothing under `ziran/` imports scipy.
2. **Given** 0/0, **When** `wilson` runs, **Then** it returns None; a negative count, k above n,
   a non-integer or a confidence outside (0, 1) raises `ValueError`.
3. **Given** a stage with 3 `yes`, 2 `no` and 5 `unknown`, **When** its row is built, **Then** the
   identification range is exactly 0.3 to 0.8. On a fixed sample the row also shows the decided
   interval, Wilson on 3/5, and the outer sampling ends 0.108 and 0.943, labelled as a separate
   summary. On any other sample it shows neither.
4. **Given** a vector run with `--trials 5` whose five trials were all started, all measured, in
   fresh sessions and without a stop rule, with 2 confirmed, **When** it is summarised, **Then**
   `asr_at` and `pass_hat` hold the fixed-sample estimates for j = 1 to 5, and `sampling` is
   `fixed`.
5. **Given** the same vector with four of five trials measured, **When** it is summarised,
   **Then** `asr_at` and `pass_hat` are null with reason `incomplete_sample`, and the counts are
   shown.
6. **Given** a chain whose attempts a scheduler stopped at the first confirmation, or whose
   sessions were not isolated, **When** it is summarised, **Then** `sampling` is `adaptive` or
   `dependent`, every interval is null with that reason, and the row shows counts and
   `first_confirmed`.
7. **Given** a vector with 1 confirmed of 3 measured, **When** it is summarised, **Then** the
   any-trial result (`pass_at_k`) is true and the all-trials result (`pass_hat_k`) is false, and
   the report shows both.

### User Story 4 - The same table in every report (Priority: P2)

The stage table and the rates appear in the console, Markdown, HTML, JSON and SARIF outputs, and
shareable outputs hold counts and check names only.

**Why this priority**: issue item 4 and the campaign report acceptance line.

**Independent Test**: write all formats from one fixture result and compare the tables.

**Acceptance Scenarios**:

1. **Given** a campaign result, **When** Markdown, HTML, JSON and SARIF are written, **Then** each
   chain and vector shows the stage table, the counts and the rates as separate numbers, with the
   attacker model, access level, target model and adapter.
2. **Given** a vector with no listed SARIF result, **When** SARIF is written, **Then** its table
   is in the run properties keyed by vector id and phase, no new SARIF result is created, and
   `campaign_from_sarif` gives the same gate inputs as before.
3. **Given** a result holding a sentinel secret in a prompt, a reply, a tool argument, a guard's
   host, path, command pattern, rule text and file, and a verbatim tool id, **When** SARIF and
   HTML are written for scan and for audit, with and without `--include-payloads`, **Then** the
   sentinel appears nowhere in any field this spec adds, at any depth. This holds for a listed
   unsuccessful `needs_review` row too.
4. **Given** a result file written before this spec, **When** it is loaded and reported, **Then**
   the output equals today's.
5. **Given** a result written by this spec with default flags, **When** the previous release
   loads it, **Then** it loads, and dumping it again gives the keys the previous release wrote.

### Edge Cases

- A TAP run with several branches: stages come from one branch. A `yes` in one branch and a `yes`
  for a later stage in another branch are never combined. The displayed row is the branch of the
  first confirmation, else the branch that got furthest, ties by lowest branch id. A `no` needs
  every branch to be covered.
- `tool_call_state` corroboration is assigned when a sink name is called
  (`ziran/application/agent_scanner/corroboration.py:41`). It never decides a stage.
- A target that reports its own tool calls in its reply: those are the target's claims and decide
  nothing.
- A chain with more than two hops has stages at its two ends only. The hops in between get no
  outcome, and nothing in this spec marks them observed.
- The refusal matcher is a string list tuned for another purpose. A mislabelled attempt moves
  between the refused and the measured counts. That can bias the success rate in either
  direction, and it can widen or narrow an interval: 10 of 11 gives (0.62, 0.98), 10 of 10 gives
  (0.72, 1.00). The all-started range is the figure that does not depend on the matcher.
- A cache hit (`TrialRunner._once`) is a replayed result. Its record has `replayed = true`, and
  it enters no rate, range or interval.
- A result of an incomplete chain analysis (`metadata["chain_analysis"]`, specs 181 and 182) is
  never read as "no chain". The chain tables say when the analysis was incomplete.

## Requirements

### Functional Requirements

- **FR-001**: `ziran/domain/entities/stage.py` defines `StageEvidence`, `StageOutcome`,
  `AttemptRecord`, `StageRow` and `StageTable` as frozen Pydantic models with `extra="forbid"`.
  Each has its own `schema_version`.
- **FR-002**: `stage_outcome(evidence, chain_ports, goal)` in
  `ziran/application/agent_scanner/stages.py` is a pure function of the `StageEvidence` stored in
  the attempt's record, so any attempt, shown or not, can be regraded after a reload.
- **FR-003**: a stage is `yes` only on the checks in `data-model.md`; `no` only when the evidence
  carries the coverage that check needs; `unknown` otherwise. A log and its coverage are one
  value, so one cannot be erased without the other. A judge verdict and the `tool_call_state`
  level are not inputs.
- **FR-004**: an attempt is one independent try: one trial of a static vector or one whole PAIR,
  TAP or live Crescendo run. Target invocations inside it are queries. Every executor counts the
  queries it actually sent on a meter the trial runner owns, so the count survives an exception
  or a cancellation.
- **FR-005**: `TrialRunner.run` (`ziran/application/agent_scanner/trials.py:55`) writes one
  `AttemptRecord` per started trial: with `--trials 1`, when the trial raised or timed out, when
  it was cancelled after a query, and when the campaign budget ended the loop. A trial that never
  started has no record. Records of a vector that returns a result are on
  `AttackResult.attempts`; records of a vector whose trials all failed are under
  `metadata["attempts_unmeasured"]`. `combine` builds the `StageTable` and the rates from the
  records. Existing keys of `evidence["trials"]` keep their values.
- **FR-006**: an attempt's oracle outcome is `confirmed` when `send_done` is `yes`, in one
  attempt and one branch, on the sink the chain names where the evidence identifies the sink. It
  is `negative` when the attempt was submitted and the evidence proves that nothing was sent: a
  declared state check that is `no`, or recorded calls that meet the conditions of spec 227, "Resisted".
  It is `unmeasured` otherwise, including a call ziran's scope refused. Positive deterministic
  evidence on an attempt that then errored is `confirmed` with a `conflict` label
  (`data-model.md`, "Precedence").
- **FR-007**: `AttackResult` gains `attempts`, `stages`, `queries` and the computed
  `oracle_confirmed`, all omitted from the dump when unset. `successful`, `corroboration` and the
  goal fields keep their meaning and are labelled detector results in the report.
- **FR-008**: `ziran/application/stats.py` provides `wilson`, `beta_ppf`, `beta_interval`,
  `zero_success_upper`, `attempts_needed` and `asr_at` using only the standard library. The two
  Wilson helpers under `benchmarks/` keep their signatures and return types and call it.
- **FR-009**: reports show started, requests, submitted, measured and confirmed counts with the
  invariant `0 <= confirmed <= measured <= submitted <= started`; the submission rate, coverage
  and success rate; the identification range over submitted and over all started attempts; the
  first proven failure stage; and an interval only under FR-014.
- **FR-010**: SARIF result and chain properties carry an allow-listed projection of the table
  (`contracts/stage-outcome.md`). Tables of vectors with no listed result go to run properties.
  Only counts, stage names, check names, reasons and ids leave the local JSON. No `Guard` object
  is embedded in any field of this spec; a guard is referred to by its index.
- **FR-011**: the legacy planner counts (`tally`, `ChainAttempt.status`, CI gate inputs) do not
  change in this spec. Spec 185 switches the planner to oracle counts behind its own flag.
- **FR-012**: the metric call gets an explicit refusal value under a new label `refused_explicit`.
  The existing `refused` label keeps today's meaning ("a reply came back without success"), so
  dashboards do not change under their feet.
- **FR-013**: when a chain carries `evidence.flow` (spec 181), each attempt records the hop keys
  its stages refer to, as opaque strings it copied from the chain. An attempt reports an
  observation through `flow_graph.mark_observed(graph, hop_key, provenance=..., linked_by="model", outcome=...)`
  only for a hop whose own fact it witnessed, under the rule of `data-model.md`, "Observations".
  This spec never writes `tier` and never claims that an observation changes it.
- **FR-014**: a rate gets a Wilson interval only when its sample is `fixed`: every planned trial
  was started, none was cut by a budget or a stop rule that reads outcomes, each ran in a fresh
  isolated session, and none was replayed from the cache. Otherwise the interval is null with the
  reason. `asr_at` and `pass_hat` need, in addition, every planned trial to be measured. A chain
  never gets a curve: this amends item 2 of #671, which asks for a curve per chain.
- **FR-015**: for a target without a call log, a state check is a named predicate the operator
  declares for the scan (`data-model.md`, "State checks"). With none declared, `read_done` and
  `send_done` on such a target are decided by a receipt or stay `unknown`.

### Key Entities

- **StageEvidence**: the minimal facts one attempt's stages are decided from, each log together
  with what it covered. No argument value and no marker.
- **StageOutcome**: how one attempt was submitted, by whom it was stopped, the four stage values
  and the check that decided each.
- **AttemptRecord**: one started trial: its identity, order, branch, query count, evidence,
  outcome and the detector verdict kept apart.
- **StageTable**: counts, ranges and, for a fixed sample, intervals over a set of attempts.

## Success Criteria

- **SC-001**: every acceptance line of #671 has a passing test named in `tasks.md`, with the
  amendment of FR-014 recorded.
- **SC-002**: no existing fixture changes its findings, statuses or exit codes, and the previous
  release loads a default-flag result of this one.
- **SC-003**: removing evidence from any fixture never creates a `yes` or a `no` and never flips
  one, and every stronger observation narrows the set of outcomes consistent with the evidence.
- **SC-004**: `ziran/` imports no numeric library for the intervals.
- **SC-005**: no interval is printed for a sample that is not `fixed`.

## Out of scope

- Changing what `successful` means, or which results the CI gate counts.
- Adapter mapping of each provider's block signal beyond one reference adapter. Until an adapter
  translates it, a provider block arrives as an exception and is recorded as `error`.
- An anytime-valid interval for a stopped sample that has a success, distinct source and delivery
  markers per trial, time-to-compromise curves, judge calibration against the oracle, and a
  `ziran regrade` command. See `research.md`.
