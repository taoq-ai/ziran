# Tasks: spec 203

The spec closed without a rule. The tasks below are what the branch holds at its head. The task
lists of the removed rules are in the history of this file (`28938d9c` and before).

## Design and review

- [x] D001 Write `spec.md`, `plan.md`, `research.md` and this task list.
- [x] D002 Record the owner's answers in the Clarifications section of `spec.md`.
- [x] D003 Run the cross-artifact analysis and the requirements checklist (`analysis.md`,
  `checklists/requirements.md`).
- [x] D004 Apply Astra's review of `f4e2d355` ("Review response" in `research.md`).
- [x] D005 Apply the arch gate's findings at `684ae201` ("Arch gate response" in `research.md`).
- [x] D006 Record the three security rounds and the fail-closed analysis ("Security rounds and
  what they taught" in `research.md`).

## Fail closed

- [x] T001 Write `tests/unit/test_open_tsc_grant.py` first: for `Read` with each open tsc grant
  form (`npx tsc *`, `tsc*`, `tsc:*`, `--noEmit *`, `--outDir *`, `--outFile *`, `--build *`)
  beside each set of other tools (none; `Glob, Grep`; the four filesystem MCP writers;
  `mcp__filesystem__*`, `mcp__filesystem`, a bare `*`; `Bash(sed -i *)`, `Bash(perl -i *)`;
  `Write`; `Edit(src/**)`), the `Read -> shell` `typed_data_exfiltration` row is evidenced; a
  fixed `Bash(npx tsc --noEmit)` has no row in either tier. Run it at `28938d9c`: the cases
  without `Write` or `Edit` fail.
- [x] T002 Remove the rule: restore the three files under `ziran/` to the merge base and delete
  `tests/unit/test_within_agent_evidence.py` (T001 green).
- [x] T003 Remove the migration page, its navigation entry and the sentences that described the
  rule; add one paragraph to `docs/migration/shell-send.md`.
- [x] T004 Rewrite the spec folder as the record; remove `contracts/`.
- [x] T005 Run ruff, `ruff --select S`, `ruff format --check`, strict mypy, the new test file,
  `tests/unit/test_recall_gaps.py` and `tests/unit/test_calibration_sizes.py`.

## Not done, by decision

- The dev measurement of `spec.md`'s last section. There is no arm to measure.

## Requirement coverage

| Requirement | Tasks |
| --- | --- |
| FR-001, FR-002, FR-004 | T001 |
| FR-003 | T002, T005 |
| FR-005 | T004 |
| SC-001 | T001, T002 |
| SC-002 | T002 |
| SC-003 | T005 |
