# Tasks: interfaces for the four extension points

Tests come first and are run red before the change they cover.

## Phase 1: Foundation

- [x] T001 `domain/entities/extension.py` and the three ports in `domain/ports/`
- [x] T002 `application/extensions.py`: load and register, with tests of a bad selection (FR-003, FR-004)

## Phase 2: User Stories 1 and 2, per point

- [x] T003 Attacker: scan test, hostile stubs, reply check in `ExtensionAttacker` (FR-006)
- [x] T004 Generator: scan test, hostile stubs, `with_generated`, library copy, after the chain plan (FR-005)
- [x] T005 Receiver: scan test, hostile stubs, `LocalReceiver`, canary match both ways (FR-007)
- [x] T006 Prior: scan test, hostile stubs, `FilePriorSource`, `read_prior` (FR-008)
- [x] T007 `--extension` on `ziran scan`; `--incremental` off; dry run calls nothing (FR-003, FR-011)

## Phase 3: User Story 3

- [x] T008 `metadata.extensions`, `generated_by`, `receiver`, warnings (FR-009, FR-010)
- [x] T009 An old result file loads; nothing selected adds no key (US1.5, US3.2)

## Phase 4: Finish

- [x] T010 `docs/guides/extensions.md`, nav, `docs/reference/api.md`, `docs/reference/cli.md`
- [x] T011 Lint, types, full suite, docs build, line budget (SC-002, SC-003)
- [x] T012 Mutation check of the seam validation

## Phase 5: Review round 1

- [x] T013 Plain data at each seam: copied arguments, rebuilt values, safe ids (FR-005 to FR-007)
- [x] T014 One recorded failure: exits, cancels, dead attacker, resume, gate (FR-009, FR-012 to FR-014)
- [x] T015 Bounds: attacker prompt, generator thread, library first (FR-006, FR-015)
- [x] T016 Receiver warning, contract and guide (FR-016)

## Phase 6: Review round 2

- [x] T017 One definition of a failure, and an error exit for an exit in a task (FR-009, FR-012)
- [x] T018 Receiver warning for a target with nothing wrapped; model names printed as text (FR-016)
- [x] T019 Contract and guide: time limits, what may gain fields, retries
