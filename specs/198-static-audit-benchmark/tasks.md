# Tasks: spec 198

Tests come first in every group and must fail before the code under them is written. `[P]` marks
tasks on different files with no dependency between them. Base: `develop` at or after
`ea2d349c`. No task needs private data.

## Phase 1: items and splits (US3)

- [ ] T001 [P] Write `tests/unit/test_static_bench_schema.py`: a valid item loads; an item with
  no licence, an unknown field, `label_source == "model_assisted"` in a `test` manifest, or
  `selection` of `queue`, `keyword` or `fixture` outside dev is rejected; a missing canary is
  rejected; derived positives, negatives and unresolved follow `data-model.md`, with and without
  `closed_world`.
- [ ] T002 [P] Write `tests/unit/test_static_bench_splits.py`: components join on each link of
  FR-011 and on a tool-set Jaccard of 0.8; built-ins do not link; the band assignment is stable
  when items are added; a hub goes to dev and marks `dev_seen`; no repository, owner, provider,
  template or duplicate is in two splits; a fourth item of one component is refused.
- [ ] T003 Add `benchmarks/static/__init__.py` and `benchmarks/static/schema.py` (T001 green).
- [ ] T004 Add `benchmarks/static/splits.py` (T002 green).
- [ ] T005 Write `benchmarks/static/rubric.md` (private data, untrusted content, outside the
  readers, what counts as a control, capability against runtime event) and
  `benchmarks/static/README.md` (dataset card template).
- [ ] T006 Convert the 30 agents of `benchmarks/ground_truth/agents` into
  `benchmarks/static/items/dev/*.json` with `selection: fixture`; write
  `benchmarks/static/manifest.json` and an empty `accepted_changes.json`.

## Phase 2: scoring (US2)

- [ ] T007 Write `tests/unit/test_static_bench_evaluate.py`: an item round-trips through
  `import_state` and `tool_inventories` to the same chains as its adapter fixture; two owners
  with the same pair are two rows; a changed middle tool is one match; a renamed type with the
  same endpoints and policy is one match and one reported type change; an item with an
  incomplete analysis is `incomplete_analysis` and its positives are misses; unresolved labels
  move the pessimistic and optimistic numbers as FR-022 says; a zero denominator is `null` with
  a reason; possible recall uses the evidenced denominator; the inventory row is scored on its
  own line.
- [ ] T008 [P] Write `tests/unit/test_bench_intervals.py`: the component bootstrap is
  deterministic under its seed, never divides by zero, returns `inconclusive` under ten
  components, and brackets a known rate on a synthetic clustered sample.
- [ ] T009 Add `benchmarks/intervals.py` (T008 green).
- [ ] T010 Add `benchmarks/static/evaluate.py` (T007 green).
- [ ] T011 [P] Extend `tests/unit/test_detection_regression_gate.py` with the interval text, then
  print Wilson intervals in `benchmarks/detection_regression.py`; gate outcomes unchanged.

## Phase 3: gate, CLI and CI (US1)

- [ ] T012 Write `tests/unit/test_static_bench_gate.py`: synthetic tables with a known
  regression (`fail`), no change (`pass`), a sparse cell (`inconclusive`), vanished predictions
  (`review`), a lost positive offset by a gain (`blocked`), a lost positive listed in
  `accepted_changes.json` (`pass`), a benign item gaining an evidenced chain (`fail`), rows from
  another data version (error); each seeded mutant fails the gate on the dev items; removing
  `curl` from the send commands fails it.
- [ ] T013 Add `benchmarks/static/regression.py` (T012 green).
- [ ] T014 Write `tests/unit/test_bench_cli.py`: exit codes of `contracts/cli.md`; an output
  path outside `ziran_results/static_bench/` is refused; `ziran_results/` is git-ignored;
  with `--verdict-only` a sentinel planted in every metric reaches neither stdout nor stderr on
  success and on a raised exception; the command is listed by `ziran --help`; with
  `benchmarks` unimportable it exits 2 with the message.
- [ ] T015 Add `ziran/interfaces/cli/bench.py` and register it in
  `ziran/interfaces/cli/main.py:_register_extra_commands` (T014 green).
- [ ] T016 Add `.github/workflows/static-bench.yml` per `contracts/cli.md`; run `actionlint`.
- [ ] T017 Document the command in `docs/reference/cli.md`.
- [ ] T018 Run ruff check, ruff format --check, mypy, both pytest suites and mkdocs build
  --strict; confirm `scanner.py` is still 750 lines and SC-005 on the existing golden outputs.

## Phase 4: data (US4; not code)

- [ ] T019 Label tools from 300 uniformly drawn providers (two labellers, FR-007), then agent
  systems to stage 1; report agreement per layer.
- [ ] T020 Freeze `static-1.0`: set the bands from `plan.md`, publish the manifest digests and
  the dataset card, and stand up the private release job against `contracts/cli.md`.
