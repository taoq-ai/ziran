# Requirements checklist: within-agent evidence for the typed exfiltration row (spec 203)

**Purpose**: requirements quality of spec 203 at its close.
**Created**: 2026-12-22, revised when the spec closed without a rule
**Feature**: [spec.md](../spec.md)

`[x]` means the criterion was reviewed and holds for the requirements.

## Completeness

- [x] CHK001 Every functional requirement maps to a task; the Requirement coverage table in
      `tasks.md` is the index.
- [x] CHK002 The one user story has requirements and success criteria (FR-001 to FR-004, SC-001
      to SC-003).
- [x] CHK003 `plan.md` states what the code does and lists every path the branch touches,
      removals included.
- [x] CHK004 The owner's four answers are in the Clarifications section, the last one with the
      conclusion it led to.

## Clarity

- [x] CHK005 The outcome is stated first and plainly: no rule ships, and why.
- [x] CHK006 The two conditions a safe rule would have needed are written down with the reason
      each grant kind fails or passes.
- [x] CHK007 The claim that an open tsc grant can write names the options and the source of
      each fact, and says what was not executed.

## Consistency

- [x] CHK008 No file in this folder or under `docs/` still describes a demotion as shipped.
- [x] CHK009 `research.md` keeps both designs' proposals with a decision and a reason for each,
      and decision 13 records the final one.
- [x] CHK010 The measurement plan says it was not run and why it is kept.

## Measurability

- [x] CHK011 Every acceptance scenario is a definition and an expected tier, checked by
      `tests/unit/test_open_tsc_grant.py`.
- [x] CHK012 FR-003 is checkable with one command, `git diff <merge base> -- ziran`.
- [x] CHK013 No count, total, rate or interval from labelled data is in this folder, stated or
      implied (G-12 hold). The bar thresholds in the kept measurement plan are criteria.

## Scope

- [x] CHK014 Nothing outside the removed rule changes: the default audit, spec 167's companion
      rule, inherited sets, skills, session findings and guards are the base's.
