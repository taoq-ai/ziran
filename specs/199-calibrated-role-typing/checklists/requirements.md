# Requirements checklist: calibrated role typing (spec 199)

**Purpose**: requirements quality of spec 199 before plan item ZIRAN-ROLE-CALIBRATION builds it.
**Created**: 2026-12-16
**Feature**: [spec.md](../spec.md)

`[x]` means the criterion was reviewed and holds for the requirements. It does not mean the
build is done.

## Completeness

- [x] CHK001 Every functional requirement maps to a task; the Requirement coverage table in
      `tasks.md` is the index.
- [x] CHK002 Each user story has requirements and a success criterion (US1: FR-005 to FR-013,
      SC-002; US2: FR-020 to FR-024; US3: FR-026 to FR-028, SC-003; US4: FR-025, SC-004).
- [x] CHK003 The spec states what develop already does, including that the CLI refuses a hybrid
      client today and that `ziran ci` runs no analysis.
- [x] CHK004 The spec ends with the open questions and says where each earlier question went;
      the owner's answers are in the Clarifications section and ADR 0003.

## Clarity

- [x] CHK005 The statistical statement names its population, its sampling and what it does not
      say (FR-007), and the artifact's population sentence carries the whole condition.
- [x] CHK006 The score is defined from one input, the final resolved proofs, so a positive
      score implies the tool is typed with the role (FR-002).
- [x] CHK007 Each role status has one trigger (FR-008), and no status adds a role to every tool.
- [x] CHK008 Each run kind maps to one family or to none (FR-019).
- [x] CHK009 The covered files of the code hash follow one stated rule and one derivation
      (FR-022), with no path listed by hand.

## Consistency

- [x] CHK010 Status names agree across spec, data model and contract (`calibrated`,
      `insufficient_support`, `no_informative_threshold`; `applied`, `stale_calibration`,
      `unsupported_profile`, `unsupported_population`).
- [x] CHK011 The lock's pull-request and release behaviour agree between FR-025, the contract
      table and spec 198's public job.
- [x] CHK012 The domain models hold no plain dict (constitution II): the block is typed and the
      private record is outside the artifact.
- [x] CHK013 The role carry-over uses the `typing` plan section and the roles digest, and is
      independent of the flag part.

## Scope and compatibility

- [x] CHK014 Without `--calibration` no output and no exit code changes; with a `rules`
      artifact roles and chains are identical (FR-014, SC-001).
- [x] CHK015 No command sends tool text to a model because of this spec (FR-004), and a test
      asserts it.
- [x] CHK016 The report block holds no threshold, count, rate or bound while the G-12 hold
      stands (FR-023).
- [x] CHK017 Breaking names the optional block and what a later role-adding profile would
      change.

## Testability

- [x] CHK018 Every code task names its test file and starts with the failing test.
- [x] CHK019 The guarantee is tested at exact boundaries and by a simulation with a declared
      tolerance (SC-002).
- [x] CHK020 The module budget is stated per file, exceptions are listed with their added
      lines, and absolute caps hold it (T022).
- [x] CHK021 `analysis.md` has no open CRITICAL or HIGH row.
