# Requirements checklist: chain flag threshold by Learn-then-Test (spec 200)

**Purpose**: requirements quality of spec 200 before plan item ZIRAN-LTT-FLAGS builds it.
**Created**: 2026-12-16
**Feature**: [spec.md](../spec.md)

`[x]` means the criterion was reviewed and holds for the requirements. It does not mean the
build is done.

## Completeness

- [x] CHK001 Every functional requirement maps to a task; the Requirement coverage table in
      `tasks.md` is the index.
- [x] CHK002 Each user story has requirements and a success criterion (US1: FR-007 to FR-013,
      SC-001, SC-002; US2: FR-021 to FR-025, SC-003, SC-007; US3: FR-016 to FR-020, SC-004,
      SC-006).
- [x] CHK003 The spec states what develop already does, including which facts are serialised
      and which are not.
- [x] CHK004 The spec ends with the open questions; the owner's answers are in the
      Clarifications section and ADR 0003 (rules 5, 6 and 7).

## Clarity

- [x] CHK005 The certified quantity is named and defined by its sampling (item 3, FR-009), and
      pooled precision is called a description.
- [x] CHK006 The key, the level comparison, ties and the outside-ladder case are each defined
      once (FR-003, FR-004).
- [x] CHK007 The walk has one start and one stop rule (FR-011), with no skipping.
- [x] CHK008 Each status has one trigger (FR-014) and each look outcome one row (FR-017), with
      the empty case first.
- [x] CHK009 Only `confirmed` may be worded as a claim, and the pending sentence is fixed
      (FR-018).

## Consistency

- [x] CHK010 One row identity is shared with spec 198, online and offline (FR-001), and a row
      has one tier (FR-002).
- [x] CHK011 Status and confirmation names agree across spec, data model and contract.
- [x] CHK012 The release statuses and their precedence agree with spec 198's contract (FR-020).
- [x] CHK013 The domain models hold no plain dict (constitution II): the flag block is typed,
      and the private record is a separate file.
- [x] CHK014 The carry-over rule uses the rows digest and the `flags` plan section, and the
      reserve is one test split (ADR 0003, rule 7).

## Scope and compatibility

- [x] CHK015 Without `--calibration` output and exit codes are byte-identical (SC-005); the gate
      ignores flags (FR-026).
- [x] CHK016 Flags cover endpoint rows only, and the report says which chains are not covered.
- [x] CHK017 The block holds no count, rate, interval or bound while the G-12 hold stands
      (FR-023), and a test proves the record file is never opened by a run.
- [x] CHK018 A filtered report says the bound does not transfer to the subset (FR-024).

## Testability

- [x] CHK019 Every code task names its test file and starts with the failing test.
- [x] CHK020 The error budget is tested by exact enumeration of a counterexample and by a
      simulation with a declared tolerance (SC-001).
- [x] CHK021 The issue's test-split acceptance is kept as written (SC-006) and tested at its
      boundaries on constructed data.
- [x] CHK022 The module budget is stated per file and held by absolute caps (T017).
- [x] CHK023 `analysis.md` has no open CRITICAL or HIGH row.
