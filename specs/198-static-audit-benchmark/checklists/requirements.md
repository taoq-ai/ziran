# Requirements checklist: static-audit benchmark (spec 198)

**Purpose**: requirements quality of spec 198 before plan item ZIRAN-STATIC-BENCH builds it.
**Created**: 2026-12-16
**Feature**: [spec.md](../spec.md)

`[x]` means the criterion was reviewed and holds for the requirements. It does not mean the
build is done.

## Completeness

- [x] CHK001 Every functional requirement maps to a task, or says why it has none (FR-035 waits
      on the G-12 hold); the Requirement coverage table in `tasks.md` is the index.
- [x] CHK002 Each user story has requirements and a success criterion (US1: FR-027 to FR-033,
      SC-001; US2: FR-024, FR-025; US3: FR-001 to FR-010; US4: FR-019, FR-034).
- [x] CHK003 The spec states what develop already does and the gap it fills.
- [x] CHK004 The spec ends with the open questions, and the owner's answers are recorded
      (Clarifications; ADR 0003, rules 1 to 4 and 7).

## Clarity

- [x] CHK005 Truth is defined once (FR-008) and every number is stated against it.
- [x] CHK006 `yes`, `no` and `unsure` have one downstream reading (FR-006), and a missing label
      has one rule (FR-007).
- [x] CHK007 Every metric has a formula with named counts and a stated denominator (FR-024),
      and every interval says when it is shown (FR-025).
- [x] CHK008 The gate verdict has a precedence with no overlap (FR-028).
- [x] CHK009 No requirement uses an unmeasured adjective; thresholds are numbers (kappa 0.6,
      Jaccard 0.8, hub share 5%, ten and thirty components, margin 0.02, mass 0.95).

## Consistency

- [x] CHK010 One row identity is used for matching, reporting and spec 200's sampling (FR-020).
- [x] CHK011 Split names agree across spec, data model, contract and plan (`dev`, `cal_roles`,
      `cal_flags`, `test`, `reserve`, `challenge`).
- [x] CHK012 The release job's steps in `contracts/cli.md` match FR-019 and FR-034 and the
      contracts of specs 199 and 200.
- [x] CHK013 The ledger keeps one plan hash per section, so roles and flags are independent
      experiments, as FR-019 says.

## Scope and compatibility

- [x] CHK014 Nothing under `ziran/` changes; default `scan`, `audit` and `ci` output and exit
      codes are unchanged (SC-005); Breaking names the one deviation from the issue.
- [x] CHK015 No rate, interval or error count can reach a public log, comment or artifact while
      the G-12 hold stands (FR-031 to FR-033, FR-035), and a test plants sentinels to prove it.
- [x] CHK016 Private labels never enter this repository (FR-018, ADR 0003 rule 1).

## Testability

- [x] CHK017 Every code task names its test file and starts with the failing test.
- [x] CHK018 Each success criterion is testable in CI, or is named a data acceptance (SC-004).
- [x] CHK019 The module budget is stated per file and held by absolute caps (T024).
- [x] CHK020 `analysis.md` has no open CRITICAL or HIGH row.
