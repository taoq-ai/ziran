# Tasks: spec 185

Tests come first in every group and must fail before the code under them is written. A test task
and the code task under it are separate tasks. `[P]` marks tasks on different files with no
dependency between them; tasks that share a test file carry none. A skipped test is reported as
skipped and never as passing. Depends on specs 186 and 184; uses spec 183 when present.

ZIRAN-CAMPAIGN-SCHEDULER builds this in parts, one pull request each, and an open task names its part:
1 is T001 to T007, 2a is T008 to T010 and T012, 2b wires them into a scan, 2c is the reports, and
3a is the rungs, T016 to T019 and T026, and 3b is T020 to T025.

## Phase 1: default off (US1)

- [x] T001 [US1] Extend `tests/unit/application/test_graph_planner.py` and
  `tests/unit/application/test_chain_status.py`: with default arguments `replan` and `attempts`
  equal today's output field by field on every existing fixture; calling `replan` with
  `policy="mean"` and `should_run` at all must fail with a missing-API error before the code
  exists; the new `ChainAttempt` fields are absent from the dump of a legacy result, which the
  previous release's models (vendored as a fixture schema) load.
- [x] T002 [US1] Add the keyword arguments to `replan` and `attempts` with `policy="legacy"` as
  the unchanged path; add the `ChainAttempt` and `ChainRank` fields with omitted-when-unset
  dumping.
  Done for `replan` and `ChainRank` (`score`, `draw`). A field is added with the code that fills
  it, so the rest comes with T012, T015 and T019, as their text says.

## Phase 2: posteriors, order and the simulation (US1)

- [x] T003 [US1] Write `tests/unit/application/test_chain_scheduler.py`, ordering part: counts
  from attempt records on each basis; replayed records skipped; the model shape rule (all nested
  gives nested; one end-to-end chain makes every chain end to end); stage counts only from
  attempts that reached the stage; `mean` and `thompson` scores; the sort key including the
  coverage preference and the total order of chain keys with and without an agent; the same
  seed, results and scheduler record give the same ranking with chains supplied in reverse
  order and in a subprocess; with injected draws a tied posterior is ordered by the draw; two
  agents with equal tool names keep separate posteriors; a cross-owner chain is keyed by scope.
- [x] T004 [P] [US1] Write `tests/unit/application/test_chain_scheduler_sim.py` per
  `contracts/simulation.md`: the three keyed streams; cases A, B, C with their assertions on
  worlds 0 to 1999; case D printed; case E equal counts under another execution order; case F.
  To keep the file near 20 seconds, the rows that are printed and not asserted use fewer worlds
  and the variant that ranks before every attempt is left to the benchmark (T022). Case F is in
  `test_chain_scheduler.py`.
- [x] T005 [US1] Extend `tests/integration/test_scanner_incremental_checkpoint.py` first: a
  resume mid-campaign gives the same order; a repeated phase draws again; a changed key or
  `flow_version` starts a new stream; a resume with a changed seed, policy, prior or threshold is
  refused; a stored target with no vector ids and a replay outcome survives.
  The threshold is compared from T012 on, when `--stop-below` exists.
- [x] T006 [US1] Implement posteriors, the model shape, the two policies and the sort key in
  `chain_planner.py`.
- [x] T007 [US1] Add `CampaignCheckpoint.scheduler`; pass policy, seed and phase occurrence from
  `phase_executor.py` and `chain_targeting.campaign_context`.

## Phase 3: stopping, the bound and the cap (US2, US4)

Before T008 (the first point is settled in `spec.md`, US2 scenario 10 and FR-008; the last two are
done with T012; the split holds for each later part):

- The tool-name fix this part waited for is in (spec 227): real scans have the oracle basis through
  the wrapper. An attempt there can stay unmeasured (`no_marker`), so the stop part has to say what
  ends a chain that only gets such attempts.
- Each part starts with a move-only split: `scanner.py`, `exploit_prior.py`, `chain_targeting.py`
  and `result_builder.py` are at or near their size limits.
- `ChainTarget` gets the chain key before T012, so that chains with the same tools and different
  owners are told apart.
- `should_run` cannot see the records in `AttemptLog.unmeasured`, so T012 has to pass them to it.

- [x] T008 [US2] In `tests/unit/application/test_chain_scheduler.py`, stop part: each stop
  reason and the precedence with `stop_also`; 28 against 29 failures at 0.10; at
  `stop_below = U(20)`, 20 continue and 21 stop; `attempts_needed` at the four thresholds;
  refused, blocked and errored attempts are not failures; a detector-level success and an
  attempted action each block `futile` and give `unverified_success` with no bound; a judge
  positive stops with `judge_positive` and is never `confirmed`; `sessions_not_isolated` when
  one measured attempt lacks `fresh_session`; `mixed_basis`; a replayed record in no count;
  `status` equal to today's rule under every policy with `outcome` beside it; `should_run`
  reads only its own chain's records and reservations.
- [x] T009 [US2] Same file, cap part: two admissions racing for the last query admit one; a
  vector with no configured maximum is refused under a cap; a timeout after one sent query
  charges one; a partial run charges what it sent; an interruption before the record is written
  charges the reservation in full on resume; a second resume charges nothing twice; library
  vectors of a stopped chain are not charged to it.
- [x] T010 [US2] Same file, anytime-validity part: a seeded simulation with history-dependent
  success chances and a stop at an arbitrary n, in which the share of runs that reach "zero
  successes and mean chance above the bound" is at most 0.05 plus three standard errors; one
  stream for the chances and another for the outcomes.
- [x] T012 [US2] Implement `should_run`, the stop reasons, the bound stream, the bound and the
  cap in `chain_planner.py` and `chain_attempts.py`, and the chain's lock with its reservations in
  `chain_admission.py`. Add `ChainRank.eligible`, the `stop_below` and `chain_queries` arguments of
  `replan`, and the comparison of both with the checkpoint on a resume, with its test in
  `test_scanner_incremental_checkpoint.py`.

- [x] T011 [US2] Write `tests/unit/application/test_chain_wiring.py` first: a declined vector is
  `skipped` with the reason; one vector per chain at a time; confirmation on trial one of three stops
  the other two; a stop takes effect at the next admission inside a phase, shown on a scripted adapter
  with the queries it received; library-form single-shot vectors of a stopped chain still run and are
  counted as library coverage; under `--stop-below` each bound-eligible attempt is reset first, runs
  alone on the adapter and skips the cache; no order of phases, trials and cancellations deadlocks; one
  outage ends no chain; the gate's exit code is equal with and without the new fields.
  It has a file of its own because the tests share one scripted target.
  `tests/integration/test_chain_scheduler_scan.py` compares whole scans with `legacy`: an effect before
  a hang or a dropped connection hides no finding, library coverage counts for no chain, and an attempt
  of `--composite` is charged with what it sent and stopped by it.
- [x] T013 [US2] Wire `Admission` into `phase_executor.py` and `trials.py`, with the records of
  finished trials readable before the next trial of the same vector is asked for. `budget` also holds
  when the campaign's budget is spent. The checkpoint keeps the records of vectors that raised, so on a
  resume a `confirmed` chain keeps its outcome and ranks last; it is tried again until a result reports
  the success (FR-008); tested in `test_scanner_incremental_checkpoint.py`.
  Without a judge, a row of attempts without an outcome only ranks a chain on the judge basis last,
  and the scan says when it starts that such chains earn no bound. Only attempts that were not
  submitted, the end of the vectors, the trials and the cap end it.

- [x] T014 [US4] Report tests for console, Markdown, HTML, JSON and SARIF
  (`tests/unit/test_chain_sarif.py`): each line of `contracts/scheduler-cli.md`; tier, observed
  hops and attempt outcome as three facts and no single level; the mixed-rung wording; the
  judge basis; the per-chain note with no count of expected wrong statements; no bound line
  with a success of any kind; no occurrence of "safe" or "secure" in a survived line; a chain
  without the contract's fields renders as today. A `no_outcome` stop is printed with the chain's
  outcome and the number of its attempts by cause. With `--trials`, the trials that a stop declined
  are not printed as unmeasured, since they never ran: today Markdown and HTML say "Reproduced: 1 of 1
  (2 unmeasured)".
- [x] T015 [US4] Extend `sarif.py`, `reports.py` and `html_report.py`; write
  `metadata["scheduler"]`. Add the `ChainAttempt` fields of `data-model.md`, except `rungs`, omitted
  from the dump when unset, and the `policy` and `stop_below` arguments of `attempts` that fill
  them. Print why a chain stopped also with one trial for each vector: only `evidence.library_form`
  and `evidence.skipped` name the reason then. Two chains of different owners are told apart by
  `ChainTarget.chain_key` there too.
  `attempts` takes the steering, whose scheduler record holds the policy and the threshold with the
  basis. `attempt_view.py` words the lines for every report and `attempt_report.py` lays them out for
  the console, Markdown and HTML. The tests are in `tests/unit/test_attempt_reports.py`, SARIF
  included, and one over whole scans in `tests/integration/test_chain_scheduler_scan.py`.
  `exhausted` is counted from the planned runs, and `tests/integration/test_chain_runs_scan.py` has one
  whole scan for each cause that keeps one from happening. US4 scenario 2 is T026.

## Phase 4: rungs (US3)

The tests of T016 and T017 are in `tests/unit/application/test_chain_rungs.py`, a file of its own for its
size, and the possible chain in `test_chain_targeting.py`. `tests/integration/test_chain_rungs_scan.py`
has one whole scan for each cause that keeps a rung from running.

- [x] T016 [US3] Extend `tests/unit/application/test_chain_targeting.py`: attacker-tactic
  library vectors of a chain's family are bound through `_render`, and `plan` attaches a canary
  egress goal naming the chain's sink (a test shows `_render` alone attaches none); the host
  rewrite and the secret-name skip apply; a family with no bindable vector records rungs 3 and
  4 as unavailable; rungs are told apart by `tactic`; a confirmation of the bound vector has
  spec 186's event on the chain's sink.
- [x] T017 [US3] In `tests/unit/application/test_chain_scheduler.py`, rung part: rung 2
  skipped without tool interception; three unsubmitted attempts in a row advance the rung, and three
  without an outcome only while the chain has no measured attempt; `no_outcome` and `exhausted`;
  with `evidence.trigger` present, empty `exposures` and complete coverage skip rung 2, unknown
  coverage skips nothing, and no value skips a user-turn rung; an exposure's tool is read from the
  entry's `node` and `owner`, and an entry without `node` falls back to today's choice; an
  `incomplete_inventory` chain is never an arm; a possible chain is an arm only with
  `--include-possible`; no code path under the scheduler assigns `tier`.
- [x] T018 [US3] Extend `tests/unit/test_campaign_executor.py` first: a chain-aimed PAIR
  vector carries the goal and is skipped once its chain is confirmed;
  `tests/unit/test_attacker_profiles.py` runs unchanged.
- [x] T019 [US3] Implement rung binding in `chain_targeting.plan` and rung progress in
  `chain_planner.py`. Add `ChainTarget.rungs`, `ChainRank.rung` and `ChainAttempt.rungs`, and the
  most queries of a PAIR, TAP and live Crescendo vector to `max_queries`.
  After a resume `plan` aims the untested vectors anew, as it does without a scheduler, and can give
  those of a live chain to one that has stopped. They then run in their library form, and the live
  chain gets fewer attempts than in an uncut scan. Plan no new vectors for a stopped chain, or keep the
  stored aim of untested ones. Done by keeping the stored aim, in `chain_rungs.py`, which holds the
  binding.

- [x] T026 [US4] US4 scenario 2: with attempts on two rungs the chain's line says that the
  bound is on the mean per-attempt rate of the measured attempts, and a rung table lists each rung's
  attempts in every report and SARIF. The line names the strongest attacker that was measured, by its rung:
  `chain_status.py` took the last one before. Tests first, in
  `tests/unit/test_attempt_reports.py`. After T019.

## Phase 5: CLI, benchmark, docs and gates

- [x] T020 CLI tests: the four flags, the rejected combinations before the adapter loads,
  the plan preview numbers and its assumption lines (12 attempts gives 0.221; 0.05 needs 59), the
  incomplete-analysis note. They are in
  `tests/integration/test_chain_scheduler_cli.py` and
  `tests/unit/application/test_chain_preview.py`.
- [x] T021 Add the flags and the preview to `ziran/interfaces/cli/main.py`.
  They are in `scheduler_options.py` and `chain_preview.py`, for the size of the callers.
- [x] T022 Write the benchmark's smoke test first (20 worlds, both decision modes, the
  production-equivalence fixture against the real `phase_executor`), then add
  `benchmarks/chain_schedule.py`.
  The unit simulation moved there from its test.
- [x] T023 Record the owner's approval of the revised simulation criteria and stop criteria
  (owner decisions 4, 10 and 17) in the pull request before the benchmark is cited for a
  default.
- [x] T024 Document the scheduler, the rungs, the stop reasons, what the bound covers and
  how to read a "survived" line in the red-teaming concept page and the CLI reference; note the
  opt-in wire change in the changelog and add this spec's section to
  `docs/migration/chain-tiers.md`.
  Custom adapters: `unseen_tools` in `docs/guides/adapters.md`.
- [x] T025 Run `ruff check .`, `ruff format --check .`, `mypy ziran/`, `pytest --cov=ziran`
  on 3.11 to 3.13.
  Locally in parts on 3.12; the whole matrix is CI's.
