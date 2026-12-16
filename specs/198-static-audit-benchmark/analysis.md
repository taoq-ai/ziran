# Analysis: static-audit benchmark (spec 198)

`spec.md`, `plan.md` and `tasks.md` read against each other, against `data-model.md`,
`contracts/cli.md`, the constitution (`.specify/memory/constitution.md`), issue #658 and the
arch gate verdict at `9ddffb3a`. The repository has no `.specify/extensions.yml`, so no hook ran.
Findings that needed an edit were fixed in the same commit as this file.

| ID | Severity | Where | Finding | Status |
| --- | --- | --- | --- | --- |
| F1 | HIGH | issue #658 acceptance against spec FR-031 | The issue asks for a `ziran bench static` command. The spec delivers `python -m benchmarks.static`, because the wheel packages `ziran` only and no `ziran` module may import `benchmarks`. | Resolved: recorded under Breaking and in research.md D18; the arch gate asked for it |
| C1 | MEDIUM | plan.md | The plan had no Constitution check, which the plan template mandates. | Fixed: section added; no violation |
| I1 | MEDIUM | data-model.md ledger, spec FR-019, contracts/cli.md step 5 | The ledger kept one plan hash for both plan sections, so registering a flag cell inside a data version would have made the role report a new experiment and spent the role reserve. | Fixed: one hash per section; each part compares against its own |
| U1 | MEDIUM | tasks.md T017b | The task asserted a flag level and role fields that this spec cannot produce. | Fixed: the level is an opaque row field filled by spec 200; role fields stay empty until spec 199 |
| G1 | MEDIUM | spec SC-004 | 150 labelled systems and an agreement report are met by data tasks (T026 to T028), not by a test. | Recorded: a data acceptance, checked when `static-1.0` is published |
| G2 | LOW | spec FR-035 | No task generates the per-release table. | Recorded: it waits on the G-12 hold; the coverage table says so |
| A1 | LOW | spec FR-012 | "Reviewed common tools" does not say who reviews. | Recorded: the list is `manifest.common_tools`, changed only through a reviewed pull request |
| I2 | LOW | data-model.md | `Family` is declared here and later imported from spec 199. | Recorded: stated in data-model.md; 199 builds second |
| D1 | LOW | spec FR-019, contracts/cli.md step 5 | The carry-over rule is stated in both. | Recorded: the FR states the design, the contract the job's steps; the wording agrees |

No CRITICAL or HIGH row is open.

## Coverage

| Requirement | Has a task | Tasks |
| --- | --- | --- |
| FR-001 to FR-007 | yes | T001, T002, T004, T005, T010, T012 |
| FR-008 | yes | T015 (rubric) |
| FR-009, FR-010 | yes | T001, T017a, T026, T027 |
| FR-011 to FR-018 | yes | T001, T007, T008, T009, T025, T028 |
| FR-019 | yes | T017b; spec 199 T016; spec 200 T011 |
| FR-020 to FR-026 | yes | T003, T006, T010 to T013 |
| FR-027 to FR-033 | yes | T014 to T022a |
| FR-034 | yes | T028; spec 199 T018; spec 200 T013 |
| FR-035 | no | by design until the hold is lifted (G2) |
| SC-001 to SC-003, SC-005 | yes | T016, T008, T018, T023 |
| SC-004 | data | T026 to T028 (G1) |

The full index is the Requirement coverage table in `tasks.md`.

## Constitution alignment

No conflict. The harness sits outside the package and nothing under `ziran/` changes. Raw graph
state and tool records are `dict[str, Any]` in benchmark models because they are serialised
replay input validated by `import_state` and `ToolInventory`.

## Unmapped tasks

None. T023 and T024 are checks; T025 to T028 are data and release-job tasks.

## Metrics

- Functional requirements: 35. Success criteria: 5.
- Build tasks: 31, all under "Out of this PR" for plan item ZIRAN-STATIC-BENCH.
- Requirements with at least one task: 34 of 35.
- Findings: 0 critical, 1 high (resolved), 4 medium, 4 low.
