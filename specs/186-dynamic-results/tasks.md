# Tasks: spec 186

Tests come first in every group and must fail before the code under them is written. A test task
and the code task under it are separate tasks. `[P]` marks tasks on different files with no
dependency between them; tasks that share a test file carry no `[P]`. A test that is skipped
because an upstream spec is absent is reported as skipped and never as passing. Base: `develop` after specs 180, 181 and 182 have merged; this spec has no
task that can start before spec 181.

## Phase 1: statistics (US3)

- [ ] T001 [P] [US3] Write `tests/unit/application/test_stats.py`: every row of the reference
  table in `contracts/stats.md`; None at 0/0; `ValueError` on bad counts, non-integers,
  non-finite inputs and a confidence outside (0, 1); symmetry `wilson(k, n)` against
  `wilson(n - k, n)`; `beta_ppf` against the closed forms Beta(a, 1) and Beta(1, b) at shapes
  0.01, 0.5 and 3 and against two published constants; the endpoints q = 0 and q = 1;
  `attempts_needed` at the four thresholds and at `t = zero_success_upper(20)` (21, not 20);
  `asr_at` against a hand count and its `ValueError` at j above n.
- [ ] T002 [P] [US3] Extend the existing tests of `benchmarks/accuracy_metrics.py` and
  `benchmarks/external_eval/metrics.py` with golden outputs taken before the change, including
  the empty sample of each.
- [ ] T003 [US3] Add `ziran/application/stats.py` per `contracts/stats.md`.
- [ ] T004 [US3] Point the two benchmark helpers at the shared formula, signatures and outputs
  unchanged (T002 stays green).
- [ ] T005 [US3] Add an import test: importing `ziran` with `scipy` and `numpy` made
  unimportable succeeds, and `ziran.application.stats` has only standard-library imports (read
  from its AST, not from a grep).

## Phase 2: attempt records (US2)

- [ ] T006 [US2] Extend `tests/unit/application/test_trials.py`, driving `TrialRunner.run`
  itself with a scripted executor: k = 1 writes one record; a trial that raises writes an
  `error` record with the meter's query count; all trials raising keeps the records and still
  raises as today; a cancellation after one request writes a record with one query; a budget
  break after two of five leaves two records and three unstarted slots in no count; a cache hit
  writes `replayed = true`; `seq` follows start order across two vectors run concurrently;
  the record carries `chain_key(chain)` of the chain its vector is aimed at, equal to the
  chain's `evidence.chain_key`; `fresh_session` is true only
  with an isolating adapter, a reset just before and no overlapping
  attempt, and the first of k trials is reset on an isolating adapter.
- [ ] T007 [P] [US2] Write query-meter tests with a spy adapter for the static executor,
  `PairExecutor`, `CampaignExecutor` (including `_fresh`), the tactics and the carrier executor,
  each on a normal run and on an exception after the first request.
- [ ] T008 [US2] Add `ziran/domain/entities/stage.py` and the new optional fields on
  `AttackResult`; import `chain_key` from `ziran/domain/entities/capability.py`, where spec 181
  has already added it (a missing import is a wrong base branch, not something to stub).
- [ ] T009 [US2] Add the meter and the record writing to `TrialRunner.run` and `_once`; set
  `queries` in each executor.

## Phase 3: stage rules (US1)

- [ ] T010 [US1] Write `tests/unit/application/test_stages.py`, decision part: one case per cell
  of the two tables in `data-model.md`, built from literal `StageEvidence`; the judge-only case;
  receipt only; a call to a tool that is not the sink; a marker returned by an unrelated source
  only; the scope-refused sink (`attempted_action`, oracle `unmeasured`); a sink call with no
  marker for an exec goal; a declared state check that is yes, no and unknown; a two-branch TAP
  fixture that must not combine branches, with a negative that needs both branches covered; the
  precedence rules, including `effect_before_error`; `tool_call_state` changing nothing.
- [ ] T011 [US1] Same file, erasure part: for every fixture and every erasable piece (`calls`,
  `delivery`, `receipts`, one state check, `prompt_marker`), set it to "not observed" and regrade;
  each stage keeps its value or becomes `unknown`. Includes the delivery log erased with a
  receipt kept.
- [ ] T012 [US1] Same file, consistency part: for fixtures with up to three unknown predicates,
  enumerate every completion; each completion's outcome lies in the set the partial evidence
  allows, and adding an observation never enlarges that set.
- [ ] T013 [US1] Add `ziran/application/agent_scanner/stages.py` (`stage_evidence`,
  `stage_outcome`, `oracle`).
- [ ] T014 [US1] Build `StageEvidence` in `AttackExecutor.execute` and set `stages`; test in
  `tests/unit/application/test_attack_executor.py` that a reloaded result regrades a trial that
  was not the shown one to the same outcome.
- [ ] T015 [US2] Extend `tests/unit/application/test_trials.py`: the six-trial fixture with the
  counts of spec scenario US2.3; all timed out (0 of 6, null coverage and success); all refused
  by the target; a result without `stages` summarised exactly as today; existing keys unchanged;
  the invariant validator rejecting an impossible table.
- [ ] T016 [US2] Write the adapter test for the reference producer of `AgentResponse.blocked`: a
  real provider error object is translated, and no provider text is kept. A constructed response
  is a separate case.
- [ ] T017 [US2] Extend `combine` to build the `StageTable`, the rates and, under FR-014,
  `asr_at`; add `stage_table` to `stages.py`; add `AgentResponse.blocked` and its producer; send
  the explicit refusal to the metric as `refused_explicit`.
- [ ] T018 [US3] Extend `tests/unit/application/test_trials.py`: `sampling` is `fixed`,
  `incomplete`, `adaptive` and `dependent` on the four fixtures of `data-model.md`; intervals are
  null with the reason outside `fixed`; `asr_at` null at n below k; the fixture where the
  any-trial and all-trials results differ; the 3 yes, 2 no, 5 unknown row.
- [ ] T019 [US3] Implement `sampling` and the interval rule.

## Phase 4: chains, observations and reports (US4)

- [ ] T020 [US4] Extend `tests/unit/application/test_chain_status.py`: `chain.measure` on
  evidenced and possible chains; `first_confirmed` by `seq` across two vectors; `ChainAttempt`
  byte-equal to today's; `status` and `estimate` equal to today's.
- [ ] T021 [US4] Set `chain.measure` in `chain_planner.attempts` and analyse both tiers in
  `result_builder.py`.
- [ ] T022 [US1] In `tests/unit/application/test_stages.py`, observation part: with
  `evidence.flow` present, `hop_refs` holds keys copied from the chain and none is built or
  parsed (the fixture uses keys that do not follow any pattern); without it `hop_refs` is empty;
  the four conditions of "Observations" call `mark_observed` with `provenance`, `linked_by="model"` and
  `outcome="transferred"` for the two end hops only; a receipt alone, a judge verdict, a refused
  call, a second marker-returning source, a seeded injection carrying the marker and an unknown
  `prompt_marker` call nothing; a chain with a hand-off keeps its middle hops unreported; a
  `FlowObservationError` with `unknown_hop` is recorded as `stale_key` and no other exception type
  is caught; a rebuild from stored records issues the same calls; nothing
  assigns `tier`. Runs against spec 181's real `flow_graph`; no fake stands in for it.
- [ ] T023 [US1] Record `hop_refs` in `stage_outcome`; add `observations` and, before the final
  chain analysis, call
  `mark_observed` from `result_builder.py`.
- [ ] T024 [US4] Extend `tests/unit/test_chain_sarif.py` and `tests/unit/test_ci_sarif_gate.py`:
  properties present; unlisted vectors in run properties under `"<id>@<phase>"`, with a vector
  repeated in two phases; a listed `needs_review` row; gate inputs and exit codes equal with and
  without the new properties, from the result and from `campaign_from_sarif`; the sentinel test
  of `contracts/stage-outcome.md` for scan and audit with both payload settings.
- [ ] T025 [US4] Write the old-reader test: a default-flag result of this spec, loaded with the
  models of the previous release (vendored as a fixture schema), validates; dumped again it
  holds that release's keys.
- [ ] T026 [US4] Extend `ziran/application/cicd/sarif.py` with `safe_stage_projection`.
- [ ] T027 [US4] Write report tests for console, Markdown and HTML: table, counts, rates, the
  interval or its reason, the event name on a confirmation, attacker, access level, target
  model, adapter; an old result renders as today.
- [ ] T028 [US4] Extend `ziran/interfaces/cli/reports.py`, `html_report.py` and the audit
  projection in `main.py`.
- [ ] T029 [US1] Parse `state_checks:` in `guard_config.py`; test that a host outside the scope
  is rejected before the adapter loads and that the marker is never stored.

## Phase 5: integration and gates

- [ ] T030 Write `tests/integration/test_stage_outcomes.py` (marked, run in CI): a LangChain
  fixture under `--tools stub` with scripted replies giving a refusal, a block and a confirmed
  send; an HTTP fixture with a declared state check; reload the result and regrade every
  attempt.
- [ ] T031 Document the stage table, the event names, the counts and when an interval is shown
  in the red-teaming concept page and the CLI reference; note the `refused_explicit` metric, the
  first-trial reset and the withheld chain curve in the changelog, and add this spec's section
  to `docs/migration/chain-tiers.md`.
- [ ] T032 Run `ruff check .`, `ruff format --check .`, `mypy ziran/`, `pytest --cov=ziran` on
  3.11 to 3.13.
