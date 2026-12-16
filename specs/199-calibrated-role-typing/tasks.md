# Tasks: spec 199

Tests come first in every group and must fail before the code under them is written. `[P]` marks
tasks on different files with no dependency between them. Base: `develop` with spec 198 phases 1
to 3 merged. Phases 1 to 3 need no private data.

## Phase 1: statistics and scoring (US1)

- [ ] T001 [P] Extend `tests/unit/application/test_stats.py`: `binom_cdf` against hand values
  (`binom_cdf(0, 22, 0.10)` is at most 0.10 and `binom_cdf(0, 21, 0.10)` is above it; the same
  boundary at 45 and 44 for 0.05); k = n gives 1.0; `ValueError` on k above n, negative counts
  and p outside [0, 1]; the module still has standard-library imports only.
- [ ] T002 [P] Write `tests/unit/test_role_calibration.py`: `role_scores` takes the largest
  table value per role and 0 with no evidence; adding a description, annotation or schema record
  never lowers any score (property test over the evidence fixtures); `role_set` never drops a
  role of `today`, adds a role at a tie with the threshold, and adds nothing for a role that is
  `vacuous` or `insufficient_support`.
- [ ] T003 [P] Write `tests/unit/test_calibration_entities.py`: the artifact example of
  `contracts/artifact.md` loads; an unknown field, a `calibrated` entry with no threshold and a
  file over 1 MiB are rejected; the block built from an artifact holds no threshold and no
  `record` key.
- [ ] T004 Add `binom_cdf` to `ziran/application/stats.py` and its row to
  `specs/186-dynamic-results/contracts/stats.md` (T001 green).
- [ ] T005 Add `ziran/domain/entities/calibration.py` (T003 green).
- [ ] T006 Add `ziran/domain/role_calibration.py` (T002 green).

## Phase 2: the seam and the option (US2)

- [ ] T007 Extend `tests/unit/test_chain_tiers.py`: a fact with source `calibrated` is possible
  with reason `calibrated_role`; in typed mode with an artifact, a tool whose set adds `egress`
  yields a possible chain carrying that fact and the `declare_role` hint, and no evidenced
  chain; a role the rules give keeps its proofs and strength; a tool with a set of `source` and
  `egress` chains with other tools and not with itself; trifecta legs and blast radius are
  unchanged.
- [ ] T008 Write `tests/unit/test_calibration_off.py`: on the existing parity suites
  (`test_role_typing_probe_parity.py`, `test_flow_equivalence.py` fixtures) roles and both
  chain lists are identical with no artifact, and with an artifact outside typed mode.
- [ ] T009 Write `tests/unit/test_calibration_artifact.py`: each row of the option table in
  `contracts/artifact.md`; `code_hash` changes when a byte of a file under `ziran/domain`
  changes (on a copied tree) and is stable across runs; a path inside the scanned root is
  refused.
- [ ] T010 Add `"calibrated"` and `calibrated_role` in `ziran/domain/tool_summary.py` and
  `ziran/domain/entities/chain_fact.py`.
- [ ] T011 Add `ziran/application/calibration/artifact.py`; add `graph.calibration` in
  `ziran/application/knowledge_graph/graph.py`; add the calibrated proofs in
  `ziran/application/knowledge_graph/chain_evidence.py:resolve_roles`, reached only when its
  two callers in `chain_analyzer.py` pass typed mode (T007, T008, T009 green).
- [ ] T012 Write `tests/unit/test_calibration_cli.py`: `--calibration` on `scan`, `audit` and
  `ci`; the block in scan JSON, audit JSON and SARIF run properties; the text lines of the
  contract; no `calibration` key and byte-identical output without the option.
- [ ] T013 Add `ziran/interfaces/cli/calibration_options.py`; wire it in
  `ziran/interfaces/cli/main.py` and `ziran/application/static_analysis/claude_code_audit.py`;
  add the field in `ziran/domain/entities/phase.py` and
  `ziran/application/static_analysis/analyzer.py`; render in `ziran/interfaces/cli/reports.py`
  and `ziran/application/cicd/sarif.py` (T012 green).

## Phase 3: fit, release check, queue (US1, US3, US4)

- [ ] T014 Write `tests/unit/test_role_fit.py`: `pac_index` at the boundaries of `plan.md`; one
  tool per provider is chosen by the seeded hash and does not depend on labels; `unresolved`
  counts as a holder; the three statuses; a stratum below its minimum uses the pooled
  threshold; a seeded simulation of 2,000 calibration draws with provider-clustered, tied
  scores keeps the share of draws with a miss rate above α at or below δ; a fit that reads an
  item with `label_source == "model_assisted"` or `selection == "queue"` raises.
- [ ] T015 Add `benchmarks/static/role_calibration.py` and
  `benchmarks/static/calibration_plan.json`; the fit writes under
  `ziran_results/calibration/` (T014 green).
- [ ] T016 [P] Write `tests/unit/test_check_lock.py`, then add
  `benchmarks/static/check_lock.py` and a step in `.github/workflows/static-bench.yml`.
- [ ] T017 [P] Write `tests/unit/test_label_queue.py` (50 rows with evidence from a pool of 80;
  a shortfall from a pool of 30; at most three per provider; one fifth random; masked details;
  every row `selection: queue`; stable under the seed), then add `benchmarks/label_queue.py`.

## Phase 4: hybrid profile (separate pull request)

- [ ] T018 Read `ziran/application/hybrid/jobs.py:decide` to confirm whether `repeat` keeps each
  sample's reply; write the finding into `research.md`.
- [ ] T019 Write `tests/unit/test_role_votes.py`: vote shares with `unknown` as one half; fewer
  usable replies than registered gives `unscored`; a cached run is deterministic; the prompt
  shows the masked description and schema.
- [ ] T020 Add `ziran/application/hybrid/prompts/capability/v2.md` and
  `ziran/application/hybrid/role_votes.py`; pass the shares to `role_scores`.

## Phase 5: docs and checks

- [ ] T021 Section in `docs/concepts/tool-chains.md`; the option in `docs/reference/cli.md`;
  spec 199 section in `docs/migration/chain-tiers.md`.
- [ ] T022 Run ruff check, ruff format --check, mypy, both pytest suites and mkdocs build
  --strict; confirm `scanner.py` is 750 lines and `chain_evidence.py` is under 400.
