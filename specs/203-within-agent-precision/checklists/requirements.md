# Requirements checklist: within-agent evidence for the typed exfiltration row (spec 203)

**Purpose**: requirements quality of spec 203 before plan item ZIRAN-WITHIN-AGENT-PRECISION
builds it.
**Created**: 2026-12-22
**Feature**: [spec.md](../spec.md)

`[x]` means the criterion was reviewed and holds for the requirements. It does not mean the
build is done.

## Completeness

- [x] CHK001 Every functional requirement maps to a task; the Requirement coverage table in
      `tasks.md` is the index.
- [x] CHK002 Each user story has requirements and a success criterion (US1: FR-001, FR-002;
      US2: FR-003, FR-004; US3: FR-005, FR-006; all three: SC-001 to SC-003).
- [x] CHK003 `plan.md` states what the code does today, with the one caller of the predicate
      that changes.
- [x] CHK004 The owner's answers are in the Clarifications section, and the open questions for
      the review are at the end of `research.md`.

## Clarity

- [x] CHK005 Each rule names its evidence condition: the runner word and the fixed tool word
      (FR-001); the grant form or the roles of the MCP tool (FR-003).
- [x] CHK006 Each rule names the row change: evidenced to possible, reason `runtime_arguments`,
      no row removed (FR-006, the contract).
- [x] CHK007 What stays unchanged is listed, not implied (FR-002, FR-004, FR-005, FR-008).
- [x] CHK008 The spec says what it leaves out and why (`WebSearch`, prompt cues, inherited sets,
      hand-offs, a general payload model).

## Consistency

- [x] CHK009 The conflict with spec 167's scenario 7 is stated in the plan, the contract and the
      tasks.
- [x] CHK010 The contract adds no field or enum value, and FR-006 says the same.
- [x] CHK011 `research.md` records both designs' proposals with a decision and a reason for each.

## Measurability

- [x] CHK012 Every acceptance scenario is a definition and an expected tier, checkable in a unit
      test without private data.
- [x] CHK013 The dev measurement names its arms, split, freeze, single read and decision rule,
      and it writes nothing to this repository.
- [x] CHK014 No count, rate or interval from labelled data is in this folder (G-12 hold).

## Scope

- [x] CHK015 No rule reads the description or prompt, a label, an owner or a repository name
      (FR-007).
- [x] CHK016 The optional arms are marked as not built, and arm C is marked as fitted on a tune
      half.
