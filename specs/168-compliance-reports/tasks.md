# Tasks: compliance ids in the reports

Base: `origin/develop` @ 0428a33e. Branch `feat/167-compliance-reports`. Test first: T001 runs red
before T002.

## Phase 1 - Tests

- [x] T001 `tests/unit/test_compliance_reports.py` (red: `ImportError: cannot import name
      'checked_ids'`).

## Phase 2 - Ids on each result (FR-001, FR-002, FR-004)

- [x] T002 `framework_ids`, `checked_ids`, `natural_key` in `compliance.py`.
- [x] T003 `AttackResult.compliance` computed field.

## Phase 3 - SARIF and reports (FR-003 to FR-008)

- [x] T004 SARIF writer.
- [x] T005 `compliance_tables`, Markdown tables and the Markdown OWASP dict fix.
- [x] T006 HTML tables.
- [x] T007 Update `test_trials.py` for the new SARIF property.

## Phase 4 - Docs and checks

- [x] T008 Docs: interpreting-results section, compliance-mapping line, index row, CLAUDE.md line.
- [x] T009 ruff check, ruff format --check, mypy, unit and integration suites; mutants on the
      writer, tables and validator.

## Phase 5 - Fix round (security and quality at 5a7e602)

- [x] T010 Unknown OWASP ids and stored values render unmapped with a note; the crosswalk error
      names ids by `repr`.
- [x] T011 Drop the SARIF reader restore and its tests; correct FR-003.
- [x] T012 Tests: ResultBuilder and MCP scoring write the ids, cache test reads the stored JSON,
      wording test catches "comply", nested-list `checked_ids`, row order, migration link, no
      block without ids.
