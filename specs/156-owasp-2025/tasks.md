# Tasks: OWASP LLM ids follow the 2025 list

Base: `origin/develop` @ 419bb10e. Branch `feat/581-owasp-2025`. Test first: T001 runs red before
T002.

## Phase 1 - Tests

- [x] T001 2025 names, LLM07 and LLM08 sets, YAML ids, SARIF, HTML and Markdown labels; moved ids
      in the OWASP, model DoS and full-coverage tests.

## Phase 2 - Enum and vectors (FR-001, FR-002)

- [x] T002 Re-key `OwaspLlmCategory` docstrings and `OWASP_LLM_DESCRIPTIONS`.
- [x] T003 `scripts/owasp_2025_remap.py`, run once on `ziran/application/attacks/vectors/`; fix the
      `# Coverage:` header comments by hand.

## Phase 3 - Consumers (FR-003 to FR-005)

- [x] T004 HTML report reads the shared names.
- [x] T005 Default policy, dynamic vector config and generator, skill CVE notes.
- [x] T006 Pentest-eval ground truth, seed cassettes and `_TYPE_OWASP`; gate stays at 3.

## Phase 4 - Docs and release note (FR-006)

- [x] T007 Regenerate coverage figures; gap titles.
- [x] T008 Docs, examples 05 to 07, migration page, mkdocs nav.

## Phase 5 - Gate fix round

- [x] T009 Remap script: commented block items, marker and `--force`, validate all before writing,
      skip symlinks; marker on every shipped vector file; tests for each.
- [x] T010 Per-category count, default policy and dynamic vector id tests; owasp-mapping.md links
      the migration page.
