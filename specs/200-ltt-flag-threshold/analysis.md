# Analysis: chain flag threshold by Learn-then-Test (spec 200)

`spec.md`, `plan.md` and `tasks.md` read against each other, against `data-model.md`,
`contracts/report.md`, the constitution (`.specify/memory/constitution.md`), issue #667 and the
arch gate verdict at `9ddffb3a`. The repository has no `.specify/extensions.yml`, so no hook ran.
Findings that needed an edit were fixed in the same commit as this file.

| ID | Severity | Where | Finding | Status |
| --- | --- | --- | --- | --- |
| C1 | CRITICAL | data-model.md `CalibrationBlock.flags` | Constitution II forbids plain dicts for domain data. The block's flag part was `dict[str, Any]`. | Resolved: `FlagBlock` and `FlagTierBlock` models |
| F1 | HIGH | issue #667 against spec item 3, FR-009 | The issue words the bound as precision over chains. The spec certifies component-balanced precision. | Resolved: the owner accepted the estimand before collection (ADR 0003, rule 5; Clarifications) |
| F2 | HIGH | spec SC-006 | The issue's acceptance, a lower bound of at least 1 − α on the test split, cannot be checked in CI because the test split is private. | Resolved: T011 tests the rule at its boundaries on constructed data; T019 is the single private look; without it a cell reads `untested` or `pending` and makes no claim (FR-018) |
| C2 | MEDIUM | plan.md | The plan had no Constitution check. | Fixed: section added; no violation |
| A1 | MEDIUM | spec FR-014, data-model.md `FlagStatus`, contracts/report.md | The status `disabled` had no defined trigger. | Fixed: removed from all three |
| I1 | MEDIUM | data-model.md, tasks.md T005, T012 | The private record was stored inside the artifact that runs load, one whitelist away from a report. | Fixed: a separate record file that no run opens; T005 asserts it |
| G1 | LOW | spec FR-008 | The stage 1 cell is a registration in the plan file, not code. | Recorded: T014 |
| D1 | LOW | spec FR-018, contracts/report.md | The pending sentence is stated in both. | Recorded: the same words; the contract is the source for the text report |

No CRITICAL or HIGH row is open.

## Coverage

| Requirement | Has a task | Tasks |
| --- | --- | --- |
| FR-001 to FR-006 | yes | T002, T004, T007 |
| FR-007, FR-008 | yes | T001, T010, T014 |
| FR-009 to FR-013 | yes | T010, T012 |
| FR-014, FR-015 | yes | T002, T006, T010 |
| FR-016 to FR-020 | yes | T011, T012, T013; spec 198 T017b |
| FR-021 to FR-026 | yes | T002, T005, T006, T008, T009 |
| SC-001, SC-002 | yes | T010 |
| SC-003, SC-005, SC-007 | yes | T006, T007 |
| SC-004 | yes | T013 |
| SC-006 | yes | T011; private run T019 (F2) |

The full index is the Requirement coverage table in `tasks.md`.

## Constitution alignment

No open conflict. C1 was a conflict with principle II and is resolved in the data model.

## Unmapped tasks

None. T015 to T017 are docs and checks; T018 and T019 are the private fit and look.

## Metrics

- Functional requirements: 26. Success criteria: 7.
- Build tasks: 19, all under "Out of this PR" for plan item ZIRAN-LTT-FLAGS.
- Requirements with at least one task: 26 of 26.
- Findings: 1 critical (resolved), 2 high (resolved), 3 medium, 2 low.
