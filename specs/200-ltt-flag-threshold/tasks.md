# Tasks: spec 200

Tests come first in every group and must fail before the code under them is written. `[P]` marks
tasks on different files with no dependency between them. Base: `develop` with spec 198 phases 1
to 3 and spec 199 phases 1 to 5 merged (T013 extends 199's `check_lock.py` and `issue.py`,
T014 its plan file, T017 its size test). Phases 1 to 4 need no private data.

## In this PR

- [x] D001 Write `spec.md`, `plan.md`, `research.md`, `data-model.md`, the contract and this task list.
- [x] D002 Record the owner's answers in the Clarifications section of `spec.md` and in ADR 0003.
- [x] D003 Run the cross-artifact analysis and the requirements checklist (`analysis.md`, `checklists/requirements.md`).

## Out of this PR

This pull request delivers the design only. Every task below is built by plan item ZIRAN-LTT-FLAGS,
test first, in the order given.

### Phase 1: identity, key and level (US2)

- [ ] T001 [P] (built by plan item ZIRAN-LTT-FLAGS)
  Extend `tests/unit/test_calibration_entities.py`: an artifact with a `flags`
  part validates; rejected are more than eight levels, an empty ladder, a ladder that is not
  strictly nested, a `certified` cell with no level or no confirmation, a level or confirmation
  on another status, a level outside the ladder, two cells for one tier, family and mode,
  shares above the budget, non-finite or out-of-range numbers, and `test_seed == seed`.
- [ ] T002 [P] (built by plan item ZIRAN-LTT-FLAGS)
  Write `tests/unit/test_chain_flag.py`:
  - `row_identity` from a scoped chain, from `evidence.agent`, from the passed owner (an audit
    finding's agent, absent from the evidence), from the one inventory holding both tools, and
    `AMBIGUOUS` with none; a scoped and an unscoped witness of one pair under one owner get the
    same identity; equal for a chain and its JSON round trip; `None` for a chain with no policy, a cycle, a single-tool
    finding, a trifecta row and an inventory group;
  - `flag_key`: no demoted fact, two demoted facts, a role fact with no confidence (0.0), no
    role fact (0.0), `leg` facts ignored;
  - meets and `flag_level` at each boundary of a three-level ladder, with equality meeting the
    level and the sentinel one past the last;
  - adding an alternative proof that is not chosen leaves the key unchanged;
  - `apply_flags` writes `flag` only on eligible chains of a certified cell; for a row with an
    evidenced and a possible copy and different ladders per tier, the evidenced copies get the
    level of the first evidenced chain under the evidenced ladder and the possible copies get
    no flag; two audit agents with identical end tools and different facts are two rows with
    their own levels; an ambiguous chain gets none; it leaves `chain_key`, `risk_score` and
    order unchanged, writes nothing for `withdrawn` and returns `incomplete_analysis` for every tier
    when `complete` is false.
- [ ] T003 (built by plan item ZIRAN-LTT-FLAGS)
  Extend `ziran/domain/entities/calibration.py` (T001 green).
- [ ] T004 (built by plan item ZIRAN-LTT-FLAGS)
  Add `ziran/application/knowledge_graph/chain_flag.py` (T002 green); change
  `benchmarks/static/rows.py` to call `row_identity`, with `tests/unit/test_static_bench_rows.py`
  still green.

### Phase 2: reports (US2)

- [ ] T005 (built by plan item ZIRAN-LTT-FLAGS)
  Write `tests/unit/test_flag_record_private.py`: `block()` on an artifact whose
  ladders and thresholds hold sentinels returns none of them, for every status, and the record
  file is never opened by `load_artifact` or `block()`.
- [ ] T006 (built by plan item ZIRAN-LTT-FLAGS)
  Extend `tests/unit/test_calibration_cli.py`: each row of the status table in
  `contracts/report.md` for scan JSON, audit JSON, scan SARIF and text; the block on an empty
  result; `scope: before_filters` and its sentence when a suppression, a severity filter or a
  baseline removed a chain; artifact digest and data version present (SC-003); an audit of two
  agents where one agent's analysis is incomplete flags nothing in the run; a scan that
  re-analyses after observations is flagged on its final chains; `flag` survives
  `campaign_from_sarif` and `ziran ci`, and `ci` adds none; the gate's result and exit code
  are equal with and without flags on the fixtures of `tests/unit/test_gate_tiers.py`; no
  `flag` key and byte-identical output without `--calibration`.
- [ ] T007 (built by plan item ZIRAN-LTT-FLAGS)
  Write `tests/unit/test_flag_projection.py` (SC-007): under a test artifact with a
  three-level evidenced ladder and a different two-level possible ladder, for each dev item of
  spec 198 the set of row identities, the number of chains collapsed into each, each row's tier
  and each row's level and flag computed offline equal those read from the audit JSON (Claude
  Code items, including one with two agents that share end tools) and the scan JSON (one
  mock-adapter item); marking one agent's unit incomplete removes every flag of that item both
  offline and in the audit.
- [ ] T008 (built by plan item ZIRAN-LTT-FLAGS)
  Extend `block()` in `ziran/application/calibration/artifact.py` and the sentences in
  `ziran/interfaces/cli/calibration_report.py` (T005 green).
- [ ] T009 (built by plan item ZIRAN-LTT-FLAGS)
  Call `apply_flags` in `ziran/application/agent_scanner/result_builder.py` (after the
  last analysis) and `ziran/application/static_analysis/claude_code_audit.py` (after the merge;
  `flag` in the allowlist); add `flag` to `CHAIN_KEYS` in `ziran/application/cicd/sarif.py`;
  pass the filter state in `ziran/interfaces/cli/main.py` (T006, T007 green).

### Phase 3: fit and confirmation (US1, US3)

- [ ] T010 (built by plan item ZIRAN-LTT-FLAGS)
  Write `tests/unit/test_learn_then_test.py`:
  - priorities depend on the seed and the item-qualified row id only; with 22 components that
    each hold the same two chain-side keys, one correct and one wrong, the contributed rows are
    not the same key everywhere, and over 2,000 seeds the share of seeds with zero errors is
    near 2^-22 and far from 1/2;
  - one row per component per level; unresolved and ambiguous rows count as errors; items with
    an incomplete analysis and ineligible rows are excluded;
  - the walk starts at level 1; a first level with n below the starting count, including 0,
    gives `insufficient_support` even when a later level has support; a first level with
    support that fails gives `no_threshold_passed`; a later level that would pass after a
    failure is not certified (SC-002); the threshold is the last level before the stop;
  - an unregistered cell gives `unsupported_population`; a component of `cal_roles` or `test`
    in the input raises; shares above the budget raise;
  - exact boundaries: 22 against 21 components with no error, and 38 against 37 with one, at
    α = δ_j = 0.10;
  - the reviewer's example by exact enumeration (38 components, half with a strict row of
    error 0.101 and a second loose row of error 0.303, half with one correct loose row): the
    walk certifies something with probability at most 0.10, and a variant that starts at the
    first level with 22 components gives 0.1021 (SC-001);
  - a heterogeneous clustered simulation, 20,000 seeded draws, two cells sharing a budget:
    false certificates over all draws are at most δ + 3 × sqrt(δ (1 − δ) / 20,000), with
    abstentions counted separately; a binomial over rows on the same data exceeds it;
  - the private record holds, per cell and level, n, e, the p-value, the recall figures with a
    component bootstrap interval, the share of eligible rows flagged and pooled precision with
    its interval (FR-013), and none of it is labelled a bound.
- [ ] T011 (built by plan item ZIRAN-LTT-FLAGS)
  Extend `tests/unit/test_learn_then_test.py` for the look: each row of the table in
  FR-017 at its boundary, with the empty case checked first, c = 0 giving a bound of 0, and the
  contradiction tail from `binom_sf` (not one minus a CDF); the look refuses to run before the
  artifact is frozen, with the calibration seed, or on components the ledger already lists; a
  retry with the same pre-look digest and components returns the cached outcome with the test
  data path made unreadable, and the ledger links the pre-look digest to the issued digest; a
  reissue with a changed code hash and an unchanged digest of test rows and levels carries the
  confirmation over with the label files unreadable, and one with a changed digest takes a new
  look only on reserve components and reads `untested` when none are left; a withdrawal changes one cell and leaves the
  other cells and the role part as they were.
- [ ] T012 (built by plan item ZIRAN-LTT-FLAGS)
  Add `benchmarks/static/learn_then_test.py`; the record goes into the
  private record file beside the artifact under `ziran_results/calibration/` (T010, T011 green).
- [ ] T013 (built by plan item ZIRAN-LTT-FLAGS)
  Extend `tests/unit/test_check_lock.py` and `tests/unit/test_issue.py`: a changed
  `flags` plan section fails verification; an artifact digest in `withdrawn` is rejected; a
  first issuance with a flag part and no lock succeeds on constructed data, takes exactly one
  look and then verifies; a reissue after a code change takes a new look only on unseen
  components; the job status follows the precedence of the contract when one cell is withdrawn
  and another is pending. Then extend `benchmarks/static/check_lock.py` and
  `benchmarks/static/issue.py`.

### Requirement coverage

Checked FR by FR in the last gate round. This table is the index from requirements to tasks.

| FR | Tasks | FR | Tasks |
|---|---|---|---|
| 001, 002 | T002, T004, T007 | 014 | T002, T006, T010 |
| 003, 004 | T002, T004 | 015 | T010 |
| 005 | T001, T003, T014 | 016, 017 | T011, T012 |
| 006 | T007 | 018 | T006, T008, T011 |
| 007 | T001, T010 | 019 | T011; spec 198 T017b |
| 008 | T014 | 020 | T013 |
| 009 to 012 | T010, T012 | 021, 022 | T002, T006, T009 |
| 013 | T010, T012 | 023 to 026 | T005, T006, T008 |

Added in that round because nothing tested it: the record assertion in T010 (FR-013).

### Phase 4: plan, docs, checks

- [ ] T014 (built by plan item ZIRAN-LTT-FLAGS)
  Freeze the evidenced ladder on dev (the single level unless dev shows discrimination
  with a populous first level); register the `flags` section in
  `benchmarks/static/calibration_plan.json`. The lock is not edited by hand: it is written by
  `python -m benchmarks.static.check_lock --write` in the release job.
- [ ] T015 (built by plan item ZIRAN-LTT-FLAGS)
  Section in `docs/concepts/tool-chains.md` (what a flag is and is not, which chains
  are covered); spec 200 section in `docs/migration/chain-tiers.md`; the fields in
  `docs/reference/cli.md`; the release statuses in `benchmarks/static/README.md`.
- [ ] T016 (built by plan item ZIRAN-LTT-FLAGS)
  Run `ruff check ziran tests benchmarks scripts`, `ruff format --check ziran tests benchmarks scripts`, `mypy ziran`, `pytest -m unit`,
  `pytest -m integration` and `mkdocs build --strict`. Once, for this pull request only, run
  `git diff --numstat $(git merge-base HEAD origin/develop)` and confirm in the pull request
  body that each excepted file gained at most the allowance listed in `plan.md`. This is a
  review check, not a test.
- [ ] T017 (built by plan item ZIRAN-LTT-FLAGS)
  Extend `tests/unit/test_calibration_sizes.py`: each new module and test file of this
  spec is at most 400 lines, `result_builder.py` is under 400 and `scanner.py` is 750. These
  are absolute caps; the test compares nothing with a base commit.

### Phase 5: data (private release job; not code)

- [ ] T018 (built by plan item ZIRAN-LTT-FLAGS)
  Fit on `cal_flags`. Inputs: the private split, the frozen plan, the frozen role part.
  Output: the artifact with the flag part, confirmation `untested`.
- [ ] T019 (built by plan item ZIRAN-LTT-FLAGS)
  The single confirmatory look on unseen test components, together with spec 199's
  test-panel report and spec 198's release table. Inputs: the frozen artifact, the ledger.
  Outputs: the ledger entry, the issued artifact, the lock written by `check_lock --write`, the
  commit status.
