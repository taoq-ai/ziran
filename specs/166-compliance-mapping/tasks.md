# Tasks: compliance crosswalk with a coverage gate

Base: `origin/develop` @ 61d7ecdb. Branch `feat/166-compliance-mapping`. Test first: T001 runs red
before T002.

## Phase 1 - Tests

- [x] T001 Unit and integration tests for the crosswalk, the lookup and the coverage script (red:
      `ModuleNotFoundError: ziran.domain.entities.compliance`).

## Phase 2 - Crosswalk (FR-001 to FR-003, FR-005)

- [x] T002 Read the sources (NIST AI 100-1, NIST AI 600-1, Regulation (EU) 2024/1689 and 2026/1744,
      NIST ISO/IEC FDIS 42001 crosswalk) and record them with retrieval dates in spec.md.
- [x] T003 `ziran/domain/entities/compliance.py` with quoted sources per row.

## Phase 3 - Gate and docs (FR-004)

- [x] T004 `benchmarks/compliance_coverage.py` with `--json` and `--strict`.
- [x] T005 Docs page, sources, unmapped list, mkdocs nav.

## Phase 4 - Checks

- [x] T006 ruff check, ruff format --check, mypy, unit and integration suites; mutants on the
      validators.

## Phase 5 - Quality fix round

- [x] T007 Strict test for an ASI id without a vector; pin NIST counts per category and the 38 ISO
      ids; stored excerpts re-check every quoted passage; ISO key `iso_42001`; CLAUDE.md line;
      docs note on results saved with 2023 OWASP meanings.
