# Requirements checklist: within-agent evidence for the typed exfiltration row (spec 203)

**Purpose**: requirements quality of spec 203 before plan item ZIRAN-WITHIN-AGENT-PRECISION
builds it.
**Created**: 2026-12-22, revised after the review at `f4e2d355` and the arch gate at `684ae201`
**Feature**: [spec.md](../spec.md)

`[x]` means the criterion was reviewed and holds for the requirements. It does not mean the
build is done.

## Completeness

- [x] CHK001 Every functional requirement maps to a task; the Requirement coverage table in
      `tasks.md` is the index.
- [x] CHK002 Each user story has requirements and a success criterion (US1: FR-001, FR-002,
      FR-004; US2: FR-001, FR-003, FR-004; US3: FR-005; SC-001 to SC-003).
- [x] CHK003 `plan.md` states what the code does today, including that role proofs are shared
      by every row and where a typed disclosure row picks its sink fact.
- [x] CHK004 The owner's answers are in the Clarifications section, and the review's eight
      findings are answered one by one in `research.md`.

## Clarity

- [x] CHK005 Each rule names its evidence condition: the original command as a simple `npx`
      command with a listed name and a trailing wildcard (FR-002); the shell's proof kind and
      what qualifies as support (FR-003); one declaration test for both (FR-001).
- [x] CHK006 The row change is named field by field (FR-004, the contract).
- [x] CHK007 What stays unchanged is stated as byte-equality, not as "same tier" (FR-005, the
      contract, SC-002, SC-003).
- [x] CHK008 The spec says what it leaves out and why (`WebSearch`, prompt cues, other runners,
      inherited sets, hand-offs, a general payload model).
- [x] CHK009 The unit's flag and its individual rows are distinguished (the contract, story 1
      scenario 2).

## Consistency

- [x] CHK010 The conflict with spec 167's scenario 7 and its `Bash(*)` twin is stated in the
      plan, the contract and the tasks.
- [x] CHK011 The contract adds no field or enum value, and FR-004 says the same.
- [x] CHK012 FR-003 defers to the role resolver for precedence and does not restate one.
- [x] CHK013 `research.md` records both designs' proposals with a decision and a reason for each.

## Measurability

- [x] CHK014 Every acceptance scenario is a definition and an expected tier or a byte-equality,
      checkable in a unit test without private data.
- [x] CHK015 The dev measurement names its two arms, the components and the split, the freeze
      before any audit, the tune run without a veto, the one locked measure run and the
      decision rule, and it writes nothing to this repository.
- [x] CHK016 The decision rule is the owner's: arm A only, unrounded C1 lower bound above -0.10
      and C2 lower bound at least 0.20, reserve declared measure rows, both label sources; C3
      reported separately.
- [x] CHK017 No count, total, rate or interval from labelled data is in this folder, stated or
      implied (G-12 hold). Re-checked after the arch gate found counts and totals in the
      previous head. The bar thresholds are criteria, not measurements.
- [x] CHK020 Guard evidence on a targeted row is required to be byte-equal (FR-004, the
      contract), with a companion-only ask guard as its test.

## Scope

- [x] CHK018 No rule reads the description or prompt, a label, an owner or a repository name
      (FR-006).
- [x] CHK019 The two proposals that are not measured are recorded with the reasons and with
      their prior exposure.
