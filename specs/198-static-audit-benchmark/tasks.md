# Tasks: spec 198

Tests come first in every group and must fail before the code under them is written. `[P]` marks
tasks on different files with no dependency between them. Base: `develop` at or after
`ea2d349c`. Phases 1 to 4 need no private data.

## In this PR

- [x] D001 Write `spec.md`, `plan.md`, `research.md`, `data-model.md`, the contract and this task list.
- [x] D002 Record the owner's answers in the Clarifications section of `spec.md` and in ADR 0003.
- [x] D003 Run the cross-artifact analysis and the requirements checklist (`analysis.md`, `checklists/requirements.md`).

## Out of this PR

This pull request delivers the design only. Every task below is built by plan item ZIRAN-STATIC-BENCH,
test first, in the order given.

### Phase 1: schema, replay and rows (US3)

- [ ] T001 [P] (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_schema.py`: a valid item loads; rejected are
  an unknown field, a missing licence, a binding with fewer than four role judgements, a tool
  or flow label with a missing original judgement, a disagreement with no adjudication reason,
  a duplicate flow, a flow naming an unknown binding, a duplicate binding id, a labelled
  binding missing from the inventories or an inventory tool with no label, a tool label with
  empty evidence, a real item with no `url` or `commit`, a generated one with no generator or
  seed, `closed_world` with an incomplete inventory, `model_assisted` outside dev (challenge
  included), a non-uniform `sampling.kind` outside dev and challenge, a constructed item
  outside dev or with a parent outside dev, a challenge item linked to another split, and a
  missing canary; an item with no family validates; a panel record validates on its own with
  no agent-system item and follows the same label, sampling and provenance rules; `unsure` and
  an unadjudicated disagreement both read as `unresolved`.
- [ ] T002 [P] (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_replay.py`: a Claude Code audit graph and
  one non-default adapter snapshot (the MCP fixture of `tests/integration/test_flow_adapters.py`)
  round-trip through JSON to the same evidenced and possible chains, with guards,
  `context_sets`, `flow_observations`, inventories, `trifecta_roles`, `blast_radius_config`,
  overrides and the cycle setting restored; a state with a node `import_state` skips, a dropped
  observation or an invalid inventory fails to load; the exported `flow` key is ignored; an
  audit item with two agent units replays to the audit's own merged result, and marking one
  unit incomplete makes the item incomplete.
- [ ] T003 (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_rows.py`: owners from `evidence.scope`, from
  `evidence.agent`, from an audit unit's agent and from the one inventory holding both tools;
  two audit agents with identical end tools and different facts are two rows; an evidenced and
  a possible chain of one identity are one evidenced row whose representative is the first
  evidenced chain; row ids are unique across items that hold the same tools; no single answer
  gives an
  `ambiguous` unresolved row; a unique owner that becomes shared keeps its row identity; a
  changed middle tool, two chain types for one policy pair and a pair displayed twice are one
  row with `collapsed` counted and the strongest tier; a chain with no policy, a cycle, a
  single-tool finding, a trifecta row and an inventory group are `uncovered` by kind; an
  inventory group is scored only with a reference inventory; mixed completeness keeps matches
  and marks the item.
- [ ] T004 (built by plan item ZIRAN-STATIC-BENCH)
  Add `benchmarks/static/__init__.py` and `benchmarks/static/schema.py` (T001 green).
- [ ] T005 (built by plan item ZIRAN-STATIC-BENCH)
  Add `benchmarks/static/replay.py` (T002 green).
- [ ] T006 (built by plan item ZIRAN-STATIC-BENCH)
  Add `benchmarks/static/rows.py` (T003 green).

### Phase 2: linkage and splits (US3)

- [ ] T007 (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_linkage.py`: components join on each link of
  FR-012 and on every parent of a composed item; common tools are removed before the Jaccard
  test; two empty tool sets do not match; the component id is stable when an unrelated item is
  added; an addition that bridges two frozen components in different splits is quarantined and
  both exposures are kept; the draw function takes the frozen linkage and seeds only, and its
  output is identical before and after pilot labels and agreement results are added.
- [ ] T008 (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_splits.py`: placement follows the order of
  FR-013 (a component touching a hub or dev-only material is in dev whatever its hash; a
  constructed child is in dev with its parents and never in challenge; a quota or post-freeze
  item linked to dev is in dev, and one linked to a private component is quarantined;
  challenge holds only whole unlinked components); system and provider components use their
  own bands; role panels come from provider-only components and a provider inside a system
  component is never a panel provider; no linked origin is in two splits; a fourth item of a
  component is left out by the seeded subsample; exclusions are listed; a split's digest
  changes when one of its items or panel records changes by a byte, and the manifest is
  rejected when a digest does not match the files (FR-018).
- [ ] T009 (built by plan item ZIRAN-STATIC-BENCH)
  Add `benchmarks/static/linkage.py` (T007 green) and `benchmarks/static/splits.py`
  (T008 green).

### Phase 3: scoring, gate, CLI and CI (US1, US2)

- [ ] T010 (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_evaluate.py`: the candidate universe does not
  change when predictions change; an explicit `no` counts on an open item; an unlabelled pair
  is negative only under `closed_world`; a prediction outside the universe is false on a closed
  item and unresolved on an open one; each formula of FR-024 on a hand table, including the
  same unresolved row counted under the tier that flags it and as U_m under the other; an
  incomplete item that keeps some matches; benign eligibility; zero denominators give `null`
  with a reason; default and typed modes are separate cells.
- [ ] T011 [P] (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_bench_intervals.py`: pooled ratio against mean of
  component ratios on a hand sample; components with a zero denominator are left out of the
  mean and counted; the bootstrap is deterministic under its seed; counts only from 10 to 29
  components; `inconclusive` under 10; a boundary sample (all hits) gives a degenerate interval
  that is labelled, not an error.
- [ ] T012 (built by plan item ZIRAN-STATIC-BENCH)
  Add `benchmarks/intervals.py` (T011 green) and `benchmarks/static/evaluate.py`
  (T010 green).
- [ ] T013 [P] (built by plan item ZIRAN-STATIC-BENCH)
  Extend `tests/unit/test_detection_regression_gate.py`: with `--intervals` the
  table shows Wilson intervals for precision, recall and FPR and none for F1; without it the
  output is byte-identical to a golden taken before the change; `render_comment` output and
  every gate outcome are unchanged; `.github/workflows/detection-accuracy.yml` does not pass
  the flag. Then change `benchmarks/detection_regression.py`.
- [ ] T014 (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_fixtures.py`: every item under
  `benchmarks/static/items/dev/` and `items/challenge/` validates; for each seeded mutant of
  FR-030 the test applies the mutant for real (the same patch the `--mutants` command applies)
  and asserts that at least one scored row of a dev item changes tier or disappears, naming the
  mode (default or typed) in which it does.
- [ ] T015 (built by plan item ZIRAN-STATIC-BENCH)
  Write the rubric (`benchmarks/static/rubric.md`), the dataset card template
  (`benchmarks/static/README.md`), the labelled dev fixtures for each mutant and the converted
  `benchmarks/ground_truth/agents` items (labelled under the rubric, `fixture` sampling), an
  empty `accepted_changes.json`, and a dev-only `manifest.json` and `linkage.json` (T014 green).
- [ ] T016 (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_gate.py`: each verdict of FR-028 on constructed
  tables, and the precedence (a lost positive in a run with a sparse cell is `blocked`, not
  `inconclusive`; a lost positive listed in `accepted_changes.json` passes); the heuristic is
  not evaluated on a cell under ten components; a digest or row-schema mismatch and rows from
  another data version are errors; `no_base` runs each head-only check of FR-027 and fails on
  an unlisted evidenced row of a benign item and on an unfound, unlisted dev positive; the
  `--mutants` command itself, run on the dev fixtures in both modes, gives `blocked` or `fail`
  for each mutant, including the `curl` one.
- [ ] T017 (built by plan item ZIRAN-STATIC-BENCH)
  Add `benchmarks/static/regression.py` (T016 green).
- [ ] T017a (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_agreement.py` (FR-010): raw agreement, Cohen's
  kappa and prevalence against hand values per role and per policy; kappa is `undefined` when a
  rater shows no variation; derived chains are compared as set overlap with no kappa; the
  freeze check passes at 0.6 on every layer-1 role and layer-2 policy, fails below it and
  defers on an undefined cell. Then add `benchmarks/static/agreement.py`.
- [ ] T017b (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_ledger.py` (FR-019): the rows digest is
  computed with the label files unreadable, is stable, and changes when one test row changes
  tier, level or identity, where the level is an opaque row field that this spec does not
  compute (spec 200, T004, fills it; until then it is absent and the digest covers tier and
  identity); an entry holds every field of the ledger table in `data-model.md`, with
  `roles_digest`, `roles` and the role part of `reserve_read` left empty until spec 199, T017;
  the ledger only appends; a retry with the same pre-look digest and components returns the
  cached outcome with test data unreadable; an unchanged rows digest for the same data version
  and `flags` plan section gives `carried`, and a changed `typing` section alone does not
  break it; it is recorded as `carried` with the source entry id and reads nothing; a changed one reads
  only flag-reserve components and records them in `reserve_read`; with the flag reserve used
  it gives `untested`; a component already in `components_read` or `reserve_read` is refused
  for a confirmatory look. Then add `benchmarks/static/ledger.py`. The roles digest is added
  and tested by spec 199, T016.
- [ ] T018 (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_main.py`: the exit codes of `contracts/cli.md`; an
  output path outside `ziran_results/static_bench/` is refused; `ziran_results/` is
  git-ignored; under `--verdict-only`, with a sentinel planted in every metric and in an
  exception message, no sentinel reaches stdout or stderr for the base-rows run, the comparison
  and the mutant run, and the INFO line of `chain_analyzer` does not appear; `ziran --help`
  lists no `bench` command, and no module under `ziran/` imports `benchmarks` (read from the
  ASTs).
- [ ] T019 (built by plan item ZIRAN-STATIC-BENCH)
  Add `benchmarks/static/__main__.py` (T018 green).
- [ ] T020 (built by plan item ZIRAN-STATIC-BENCH)
  Write `tests/unit/test_static_bench_workflow.py`: the workflow file passes
  `--verdict-only` on every `python -m benchmarks.static` step, passes the head's `--data` to the base
  step, exports the base with `git archive` and runs the base step with `PYTHONPATH` set to
  that export and its working directory inside it, has the `no_base` branch, lists every path
  of the contract in its filter, ends with the lock check step of spec 199 once that exists,
  requests
  `contents: read` only and has no upload, comment or summary step.
- [ ] T021 (built by plan item ZIRAN-STATIC-BENCH)
  Add `.github/workflows/static-bench.yml` (T020 green); run `actionlint`.
- [ ] T022 (built by plan item ZIRAN-STATIC-BENCH)
  Document the command in `benchmarks/README.md`.
- [ ] T022a (built by plan item ZIRAN-STATIC-BENCH)
  Extend `tests/unit/test_static_bench_main.py`: an integration-marked test builds two
  tiny git revisions whose analysis differs, runs the workflow's base and head commands as the
  workflow does, and asserts the base rows differ from the head rows, so the base ran its own
  code.

### Phase 4: checks

- [ ] T023 (built by plan item ZIRAN-STATIC-BENCH)
  Run `ruff check ziran tests benchmarks scripts`, `ruff format --check ziran tests benchmarks scripts`, `mypy ziran`, `pytest -m unit`,
  `pytest -m integration` and `mkdocs build --strict`. Confirm SC-005 on the golden suites
  `tests/unit/test_chain_output_no_leak.py`, `tests/unit/test_gate_tiers.py` and
  `tests/unit/test_chain_tiers.py` (unchanged and green). Once, for this pull request only, run
  `git diff --numstat $(git merge-base HEAD origin/develop) -- ziran/` and confirm in the pull
  request body that it is empty. This is a review check, not a test.
- [ ] T024 (built by plan item ZIRAN-STATIC-BENCH)
  Assert in `tests/unit/test_static_bench_sizes.py` that every file under
  `benchmarks/static/`, `benchmarks/intervals.py` and each new test file is at most 400 lines
  and that `scanner.py` is 750. These are absolute caps and stay true for later pull requests;
  the test compares nothing with a base commit.

### Requirement coverage

Checked FR by FR in the last gate round. Tasks name files and behaviours and mostly do not cite
FR numbers, so this table is the index.

| FR | Tasks | FR | Tasks |
|---|---|---|---|
| 001 | T001, T002, T005 | 019 | T017b; spec 199 T016; spec 200 T011 |
| 002 | T002, T005 | 020 to 022 | T003, T006 |
| 003 | T001, T002 | 023 | T003, T010 |
| 004 to 006 | T001, T004 | 024 | T010, T012 |
| 007 | T010, T012 | 025 | T011, T012 |
| 008 | T015 (rubric) | 026 | T013 |
| 009 | T001; T026, T027 (process) | 027 | T016, T020, T022a |
| 010 | T017a; T027 (report) | 028, 029 | T016, T017 |
| 011 | T001, T008, T025 | 030 | T014, T015, T016 |
| 012, 016 | T007, T009 | 031, 032 | T018, T019 |
| 013 to 015, 017 | T008, T009 | 033 | T020, T021 |
| 018 | T001 (canary), T008 (digests), T028 | 034 | T028; spec 199 T018; spec 200 T013 |
| | | 035 | T015, T028 for the card; no task for the release table until the owner lifts the hold |

Added in that round because nothing built or tested them: T017a (FR-010), T017b (FR-019) and
the digest assertions in T008 (FR-018).

### Phase 5: data (US4; not code)

- [ ] T025 (built by plan item ZIRAN-STATIC-BENCH)
  Build the provider frame and the system frame and resolve owners and duplicates;
  list the exclusions; build the linkage graph over both frames; set the bands from `plan.md`
  and the draw rules and seeds; freeze all of it together and publish the linkage digest.
  Inputs: the public sources of `research.md`. Outputs: the private frames, `providers.json`,
  `linkage.json`, the manifest with bands. No draw and no annotation before this.
- [ ] T026 (built by plan item ZIRAN-STATIC-BENCH)
  Pilot (50 systems, 100 providers) on dev material and a separate pilot draw that is
  assigned to dev. Outputs: the agreement report, rubric changes. The pilot changes no band, no
  seed and no draw rule.
- [ ] T027 (built by plan item ZIRAN-STATIC-BENCH)
  Draw the private system samples and the provider panels from the frozen linkage
  (one provider per provider-only component, three bindings each), label them under FR-009,
  report agreement per FR-010. Outputs: private items and panel records per split.
- [ ] T028 (built by plan item ZIRAN-STATIC-BENCH)
  Publish `static-1.0`: the split digests (panel records included) and the dataset
  card; create the private look ledger; define the private job `static-bench-release` in the
  private data repository against `contracts/cli.md`.
