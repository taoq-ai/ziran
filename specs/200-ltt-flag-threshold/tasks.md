# Tasks: spec 200

Tests come first in every group and must fail before the code under them is written. `[P]` marks
tasks on different files with no dependency between them. Base: `develop` with spec 199 phases 1
to 3 merged. Phases 1 to 3 need no private data.

## Phase 1: the score (US2)

- [ ] T001 [P] Extend `tests/unit/test_calibration_entities.py`: an artifact with a `flags`
  part loads; more than eight levels, a `certified` cell with no level, two cells for one tier,
  family and mode, and shares above the budget are rejected.
- [ ] T002 [P] Write `tests/unit/test_chain_flag.py`: `flag_key` on synthetic chains (no
  demoted fact, two demoted facts, a role fact with no confidence, a restricting guard, an
  incomplete inventory, a chain with no role fact); the order of FR-002; `flag_level` at each
  boundary of a three-level ladder; the key is equal for a chain and its JSON round trip;
  adding a supplier-side proof never moves a chain to a looser level number;
  `apply_flags` writes `evidence.flag` only in a certified cell, leaves `chain_key`,
  `risk_score` and chain order unchanged, and returns `incomplete_analysis` when the run's
  analysis is incomplete.
- [ ] T003 Extend `ziran/domain/entities/calibration.py` (T001 green).
- [ ] T004 Add `ziran/application/knowledge_graph/chain_flag.py` (T002 green).

## Phase 2: reports (US2)

- [ ] T005 Extend `tests/unit/test_calibration_cli.py`: each row of the status table in
  `contracts/report.md` for scan JSON, audit JSON, SARIF and text; the block on an empty
  result; `scope: before_filters` when a suppression removed a chain; artifact digest and data
  version present (SC-003); the gate's result and exit code equal with and without flags
  (`tests/unit/test_gate_tiers.py` fixtures); no `flag` key and byte-identical output without
  `--calibration`.
- [ ] T006 Call `apply_flags` after `analyze_tiers()` in
  `ziran/application/agent_scanner/result_builder.py` and
  `ziran/application/static_analysis/claude_code_audit.py`; set the input family in
  `ziran/interfaces/cli/main.py`; extend `block()` in
  `ziran/application/calibration/artifact.py`; render in `ziran/interfaces/cli/reports.py` and
  `ziran/application/cicd/sarif.py` (T005 green).
- [ ] T007 Confirm `result_builder.py` is under 400 lines and `scanner.py` is 750
  (`tests/unit/application/test_scanner_size.py`).

## Phase 3: fit and confirmation (US1, US3)

- [ ] T008 Write `tests/unit/test_learn_then_test.py`: priorities do not depend on labels; one
  chain per component per level; `unresolved` counts as false; the start level is the first
  with enough components; the walk stops at the first failure and a later passing level is not
  certified (SC-002); no observation at the first level gives `insufficient_support`; an
  unregistered cell gives `unsupported_population`; a component of `cal_roles` in the input
  raises; the zero-error boundary (22 and 21 components at α = 0.10, δ = 0.10) and one more
  error; a seeded simulation of 5,000 draws on clustered nulls keeps false certificates at or
  below δ_j, and a binomial over chain rows on the same data exceeds it (SC-001).
- [ ] T009 Extend `tests/unit/test_learn_then_test.py` for confirmation: the lower bound
  against `beta_ppf` hand values, 0 at c = 0 and null at n = 0; `confirmed`, `pending` and
  contradicted at their boundaries; fresh randomness on test; a second run on the same test
  data after a failure is refused without a new look entry.
- [ ] T010 Add `benchmarks/static/learn_then_test.py`; the record goes into the artifact's
  private `record` under `ziran_results/calibration/` (T008, T009 green).
- [ ] T011 Write `tests/unit/test_flag_record_private.py`: a block built from an artifact with a
  full record holds none of the record's values (sentinels), then confirm `block()` passes.
- [ ] T012 Add the three release statuses to the release-job notes in
  `benchmarks/static/README.md`.

## Phase 4: data and docs

- [ ] T013 Freeze the evidenced ladder on dev; register the stage 1 cell, its share and the
  seed in `benchmarks/static/calibration_plan.json`; update `calibration.lock`'s plan hash.
- [ ] T014 Section in `docs/concepts/tool-chains.md` (what a flag is and is not); spec 200
  section in `docs/migration/chain-tiers.md`; the fields in `docs/reference/cli.md`.
- [ ] T015 Run ruff check, ruff format --check, mypy, both pytest suites and mkdocs build
  --strict.
- [ ] T016 First flag artifact on `cal_flags`, then the confirmation run on `test` (private
  release job; not code).
