# Tasks: spec 199

Tests come first in every group and must fail before the code under them is written. `[P]` marks
tasks on different files with no dependency between them. Base: `develop` with spec 198 phases 1
to 3 merged (T018 adds a step to the workflow of spec 198, T021). Phases 1 to 4 need no private
data.

## In this PR

- [x] D001 Write `spec.md`, `plan.md`, `research.md`, `data-model.md`, the contract and this task list.
- [x] D002 Record the owner's answers in the Clarifications section of `spec.md` and in ADR 0003.
- [x] D003 Run the cross-artifact analysis and the requirements checklist (`analysis.md`, `checklists/requirements.md`).

## Out of this PR

This pull request delivers the design only. Every task below is built by plan item ZIRAN-ROLE-CALIBRATION,
test first, in the order given.

### Phase 1: statistics, family, entities, scores (US1)

- [ ] T001 [P] (built by plan item ZIRAN-ROLE-CALIBRATION)
  Extend `tests/unit/application/test_stats.py`: `binom_cdf` at the exact
  boundaries (`binom_cdf(0, 22, 0.10) <= 0.10 < binom_cdf(0, 21, 0.10)`; the same at 45 and 44
  for 0.05; `binom_cdf(1, 38, 0.10) <= 0.10 < binom_cdf(1, 37, 0.10)`); against a direct
  `math.comb` sum for n up to 60; n = 100,000 returns a finite value in [0, 1] without overflow;
  k = n gives 1.0; p = 0 and p = 1; `binom_sf(k, n, p) + binom_cdf(k - 1, n, p)` equals 1 to
  1e-12 for moderate n; `binom_sf` of a far tail is a small positive number, not 0.0 from a
  subtraction; `ValueError` on bad counts and p outside [0, 1]; the module still has
  standard-library imports only.
- [ ] T002 [P] (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_input_family.py`: each row of the table in FR-019,
  including Bedrock, an MCP snapshot file, a Python-only audit and a mixed audit giving none;
  `main.py` holds no framework set of its own and imports the one in `family.py`; no module
  under `ziran/application` imports from `ziran/interfaces` (read from the ASTs; the closure
  walk reads files by path and imports nothing); `hashed_paths(["static_definition"])` contains
  `claude_code_guards.py`, `claude_mcp_config.py`, `claude_code_plugin.py`,
  `interfaces/cli/guard_config.py`, `claude_code_audit.py` and `family.py`; an import inside a
  function and one under `TYPE_CHECKING` are followed; a `.yaml` beside a closure module and one in a subdirectory with no module
  (`ziran/application/attacks/vectors/`) are
  covered; a module named in the add-list is covered; and a trace test runs the audit and a
  mock-adapter scan on the dev fixtures under `sys.setprofile` and asserts that every `ziran`
  file that executed is in `hashed_paths` for its family.
- [ ] T003 [P] (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_calibration_entities.py`: the artifact example of
  `contracts/artifact.md` validates; rejected are an unknown field, a `calibrated` entry with no
  threshold or a threshold of 0, a threshold on another status, α or δ outside (0, 1) or not
  finite, role deltas above the budget, and a table value outside [0, 1]; a `CampaignResult`
  with no block dumps no `calibration` key.
- [ ] T004 [P] (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_role_calibration.py`: `role_scores` reads final resolved
  proofs, takes the largest table value per role and gives 0 for a role with no final proof and
  for an `unknown` proof; for every tool of the role-typing fixtures, including an opaque graph
  id whose differently named summary has only name-verb evidence for `source`, an overridden
  tool and a code tool with `egress` removed, a score above 0 implies the role is in the final
  resolved roles; adding a description, annotation or schema record for a role never lowers
  that role's score with other inputs fixed (property test over the evidence fixtures); `added_roles` returns nothing for a role in `final`, a role
  in `removed`, a role that is not `calibrated` or a score below the threshold, and includes a
  score equal to the threshold.
- [ ] T005 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Add `binom_cdf` and `binom_sf` to `ziran/application/stats.py` and their rows to
  `specs/186-dynamic-results/contracts/stats.md` (T001 green).
- [ ] T006 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Add `ziran/application/calibration/__init__.py` and `family.py` (T002 green);
  `ziran/domain/entities/calibration.py` and the field in `ziran/domain/entities/phase.py` and
  `ziran/application/static_analysis/analyzer.py` (T003 green);
  `ziran/domain/role_calibration.py` (T004 green).

### Phase 2: artifact, option and block (US2)

- [ ] T007 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_calibration_artifact.py`: each row of the option table in
  `contracts/artifact.md`; a file over 1 MiB is refused; for every file that
  `hashed_paths(families)` yields on a copied tree, changing one byte changes `code_hash` and
  makes `check_lock --release` fail, in particular the audit merge, the plugin loader, the
  guards loader, the MCP config loader and the operator config loader with the scorer
  untouched; a file outside the closure (a doc, a test) does not change it; the hash is stable
  across runs; a path inside the scanned root is refused; `block()` on an artifact whose
  thresholds hold sentinels returns none of them; an artifact file with a `record` key or any
  other unknown key is rejected.
- [ ] T008 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_calibration_off.py`: on the fixtures of
  `tests/unit/test_role_typing_probe_parity.py`, `tests/unit/test_flow_equivalence.py` and
  `tests/unit/test_chain_tiers.py`, final resolved roles and both chain lists are identical with
  no artifact and with a `rules` artifact, in default and typed mode, including a tool whose
  summary name differs from its id, a tool with no summary, an overridden tool and a code tool.
- [ ] T009 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_calibration_cli.py`: `--calibration` on `scan` and `audit`;
  the block (with family, mode, profile, population) in scan JSON, audit JSON and SARIF run
  properties; the text lines of the contract; `ziran ci` has no such option, keeps a block
  that its JSON or SARIF input carries and adds none to an input without one; byte-identical
  output and no `calibration` key without the option; with the option, no LLM client is
  constructed and no network call is made (FR-004).
- [ ] T010 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Add `ziran/application/calibration/artifact.py` (T007 green).
- [ ] T011 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Add `ziran/interfaces/cli/calibration_options.py` and
  `ziran/interfaces/cli/calibration_report.py`; wire them in `ziran/interfaces/cli/main.py`,
  `ziran/application/static_analysis/claude_code_audit.py`, `ziran/interfaces/cli/reports.py`
  and `ziran/application/cicd/sarif.py`; add the two attributes in
  `ziran/application/knowledge_graph/graph.py` (T008, T009 green).

### Phase 3: the seam, with injected scores (US2)

- [ ] T012 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Extend `tests/unit/test_chain_tiers.py`: a fact with source `calibrated` is possible
  with reason `calibrated_role`; with `graph.added_role_scores` injected and typed mode on, a
  tool whose score adds `egress` yields a possible typed chain carrying that fact and the
  `declare_role` hint; an evidenced witness of the same chain wins; a role removed by an
  override or by the code-tool rule is not added; in default mode the injected scores change
  nothing; pattern, policy and inventory chains, trifecta legs and the blast radius are
  identical with and without the injection; a tool made both source and sink chains with others
  and not with itself; endpoint caps and the grouped inventory row behave as before
  (`tests/unit/test_flow_perf.py` fixtures).
- [ ] T013 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Add `"calibrated"` in `ziran/domain/tool_summary.py` and
  `ziran/domain/entities/chain_fact.py`; add `calibrated_proofs` in
  `ziran/application/knowledge_graph/chain_evidence.py`; read it in
  `chain_analyzer.py:_find_typed_chains` (T012 green; T008 still green).

### Phase 4: fit, release check, queue (US1, US3, US4)

- [ ] T014 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_role_fit.py`:
  - priorities depend on the seed and the id only, and two bindings with one fingerprint get
    different priorities;
  - two providers joined in one component cast one vote, that of the smaller priority; the
    sample is the smallest-priority `yes` binding of that provider's panel record; `unsure` is
    never sampled; a component with no `yes` contributes nothing; a catalogued binding in a
    panel (an alias-table tool, an operator override) is left out of the sample (FR-001);
  - the fit runs from panel records alone, with no agent-system item, and scores each binding
    through `resolve_roles` on its tool record; a true holder that is not typed scores 0 and
    is counted in n; with every sampled holder untyped the status is
    `no_informative_threshold`, never `calibrated`;
  - `pac_index` at the boundaries of `plan.md`;
  - the three statuses, with a threshold of 0 giving `no_informative_threshold`;
  - the fixed-rule bound of FR-009: a hand value for m below n, 1 for m = n > 0, null for n = 0;
  - the sensitivity fit adds `unsure` bindings and reports a status change;
  - a panel record that is not human-labelled, not uniformly sampled, inside a system
    component or missing from the split digest is refused;
  - a heterogeneous clustered simulation (two provider types with different holder counts and
    miss rates, tied scores), 20,000 seeded draws: false issuances over all draws are at most
    δ + 3 × sqrt(δ (1 − δ) / 20,000); abstentions are counted separately.
- [ ] T015 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_role_report.py` (FR-012): the representative miss rate with
  its Wilson interval; the provider-averaged missed-role loss with a whole-provider resampling
  interval on a hand sample; bindings with no role counted; an interval containing the target is
  not reported as meeting it; strata appear as descriptions with no status.
- [ ] T016 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_release_sequence.py`, against the ledger of spec 198
  (`benchmarks/static/ledger.py`, T017b):
  - the fit refuses to run the test-panel report before the role part is frozen, and the report
    is refused twice for one frozen experiment;
  - the roles digest is computed from the tool records of the test role panel with the label
    files unreadable, is stable, and changes when the final resolved roles of one binding
    change; it does not change when only a chain row changes, and the rows digest does not
    change when only a single-tool provider gains a role;
  - a reissue with a changed code hash and an unchanged roles digest, for the same data version
    and `typing` plan section (a changed `flags` section alone does not break it), carries the role test report over with the label files unreadable and writes
    `roles: carried` with the source entry id;
  - a reissue with a changed roles digest reads only role-reserve components, records them in
    `reserve_read`, and never the 150 panel components an earlier entry read;
  - with the role reserve used, the role test report is marked `untested`, the role part of the
    artifact is still issued from the refit on `cal_roles`, and no test label is read;
  - roles and flags are independent: each of the four combinations of changed and unchanged
    digests gives the expected pair of ledger states.
- [ ] T017 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Add the roles digest and the role carry-over to `benchmarks/static/ledger.py`; add
  `benchmarks/static/role_calibration.py` and the `typing` section of
  `benchmarks/static/calibration_plan.json`; outputs go under `ziran_results/calibration/`
  (T014, T015, T016 green).
- [ ] T018 [P] (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_check_lock.py` and `tests/unit/test_issue.py`: each row
  of the release-check table: without `--release`, a changed plan section, manifest digest,
  profile or code hash each warn and exit 0, so a pull request that registers a flag cell or a
  new data version passes the step; with `--release`, a stale plan section, a changed score
  table, changed code, a changed audit merge and a changed plugin loader each fail;
  `--release` without `--artifact` exits 2; a swapped private file whose digest is not the
  locked one fails in both modes; verification never writes; a first issuance with no lock
  succeeds on constructed panel records and the issued pair then verifies; after a code change
  verification fails, a reissue succeeds and verifies, and the old digest is in `withdrawn`;
  issuance refuses inputs whose manifest or plan hash does not match. Then add
  `benchmarks/static/check_lock.py`, `benchmarks/static/issue.py` and a pull-request step in
  `.github/workflows/static-bench.yml`.
- [ ] T019 [P] (built by plan item ZIRAN-ROLE-CALIBRATION)
  Write `tests/unit/test_label_queue.py` (50 rows with evidence from a pool of 80;
  a shortfall from a pool of 30; at most three per provider; one fifth random; masked details;
  every row has `queue` sampling; stable under the seed), then add `benchmarks/label_queue.py`.

### Requirement coverage

Checked FR by FR in the last gate round. This table is the index from requirements to tasks.

| FR | Tasks | FR | Tasks |
|---|---|---|---|
| 001 | T014 | 015 to 018 | T012, T013 |
| 002, 003 | T004, T006 | 019 | T002, T006 |
| 004 | T007, T009 | 020 | T007, T010 |
| 005, 006 | T014, T017 | 021 | T009, T011 |
| 007 | T003 (population sentence), T009 (report line) | 022 | T002, T007 |
| 008 to 010 | T014, T017 | 023, 024 | T003, T007, T009, T011 |
| 011 | T017, T018 | 025 | T018 |
| 012 | T015, T016, T017 | 026 to 028 | T019 |
| 013 | T014 | 014 | T004, T008 |

Added in that round because nothing built or tested them: the roles digest and role carry-over
in T016 and T017 (spec 198, FR-019), the catalogued-tool exclusion in T014 (FR-001), the
no-model assertion in T009 (FR-004) and the recursive data-file case in T002 (FR-022).

### Phase 5: docs and checks

- [ ] T020 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Section in `docs/concepts/tool-chains.md`; the option in `docs/reference/cli.md`;
  spec 199 section in `docs/migration/chain-tiers.md` (the optional block; what a later
  role-adding profile would change).
- [ ] T021 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Run `ruff check ziran tests benchmarks scripts`, `ruff format --check ziran tests benchmarks scripts`, `mypy ziran`, `pytest -m unit`,
  `pytest -m integration` and `mkdocs build --strict`. Once, for this pull request only, run
  `git diff --numstat $(git merge-base HEAD origin/develop)` and confirm in the pull request
  body that each excepted file gained at most the allowance listed in `plan.md`. This is a
  review check, not a test.
- [ ] T022 (built by plan item ZIRAN-ROLE-CALIBRATION)
  Assert in `tests/unit/test_calibration_sizes.py` that each new module and test file
  of this spec is at most 400 lines, `chain_evidence.py` and `phase.py` are under 400,
  and `scanner.py` is 750. These are absolute caps on named files and stay true for later pull
  requests; the test compares nothing with a base commit.

### Phase 6: data (not code)

- [ ] T023 (built by plan item ZIRAN-ROLE-CALIBRATION)
  First role issuance on the labelled `cal_roles` panel in the private release job
  (`benchmarks.static.issue`). Inputs: the private panel records, the frozen plan. Outputs: the
  artifact under `ziran_results/calibration/`, the private record file beside it, and the lock
  written from the artifact. Once spec 200 is merged the same step also fits flags and takes the look.
