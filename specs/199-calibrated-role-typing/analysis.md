# Analysis: calibrated role typing (spec 199)

`spec.md`, `plan.md` and `tasks.md` read against each other, against `data-model.md`,
`contracts/artifact.md`, the constitution (`.specify/memory/constitution.md`), issue #666 and
the arch gate verdict at `9ddffb3a`. The repository has no `.specify/extensions.yml`, so no hook
ran. Findings that needed an edit were fixed in the same commit as this file.

| ID | Severity | Where | Finding | Status |
| --- | --- | --- | --- | --- |
| C1 | CRITICAL | data-model.md `CalibrationBlock`, `CalibrationArtifact` | Constitution II forbids plain dicts for domain data. The report block held `role_typing: dict[str, Any]` and the artifact held `record: dict[str, Any]`. | Resolved: `RoleBlock` and `RoleBlockEntry` models; the private record left the domain model for a separate file that no run loads (FR-020, T007) |
| F1 | HIGH | issue #666 acceptance against spec FR-006, FR-012 | The issue asks for one threshold by conformal risk control and a test-split miss rate "within its Wilson interval". The spec certifies a per-role threshold and does not report an interval that contains the target as meeting it. | Resolved: research.md D1 records the choice and the rejected alternative; FR-012 still reports the issue's quantity on the test panel |
| C2 | MEDIUM | plan.md | The plan had no Constitution check. | Fixed: section added |
| C3 | MEDIUM | spec FR-015 to FR-018, constitution VI | The seam for added roles has no producer in this release, which sits against YAGNI. | Recorded as a justified exception in the plan: issue item 5 asks that near-threshold roles reach the possible tier; about 30 lines; tested with injected scores |
| A1 | MEDIUM | data-model.md `PartStatus` | The status `disabled` had no defined trigger. | Fixed: removed here and in spec 200 |
| I1 | MEDIUM | tasks.md T016 | The role carry-over compared "the same plan", which a flag-cell registration would break. | Fixed: it compares the `typing` plan section |
| G1 | MEDIUM | spec SC-005, FR-012 | The test-panel report needs private data. | Recorded: T015 tests the computation on constructed data; T023 is the private run |
| C4 | LOW | spec FR-020, FR-022, constitution IV | The artifact and the hashed sources are read synchronously. | Recorded in the Constitution check: once, at the CLI entry, as `load_operator_config` is today |
| I2 | LOW | plan.md module table | `benchmarks/static/ledger.py`, which T017 extends, was not listed. | Fixed: row added with its lines |
| I3 | LOW | spec FR-022 | "The closure narrows by itself" did not hold for data files once the walk became recursive. | Fixed: the sentence now says data files stay fully covered |

No CRITICAL or HIGH row is open.

## Coverage

| Requirement | Has a task | Tasks |
| --- | --- | --- |
| FR-001 to FR-004 | yes | T004, T006, T007, T009, T014 |
| FR-005 to FR-013 | yes | T014 to T018 |
| FR-014 | yes | T004, T008 |
| FR-015 to FR-018 | yes | T012, T013 |
| FR-019 | yes | T002, T006 |
| FR-020 to FR-024 | yes | T003, T007, T009 to T011 |
| FR-025 | yes | T018 |
| FR-026 to FR-028 | yes | T019 |
| SC-001 to SC-004 | yes | T008, T014, T019, T018 |
| SC-005 | yes | T015; private run T023 (G1) |

The full index is the Requirement coverage table in `tasks.md`.

## Constitution alignment

No open conflict. C1 was a conflict with principle II and is resolved in the data model. C3 is
a recorded exception under principle VI. The in-process framework set moves from the CLI to the
application layer, which restores the inward dependency rule for the family mapping.

## Unmapped tasks

None. T020 to T022 are docs and checks; T023 is the private issuance.

## Metrics

- Functional requirements: 28. Success criteria: 5.
- Build tasks: 23, all under "Out of this PR" for plan item ZIRAN-ROLE-CALIBRATION.
- Requirements with at least one task: 28 of 28.
- Findings: 1 critical (resolved), 1 high (resolved), 5 medium, 3 low.
