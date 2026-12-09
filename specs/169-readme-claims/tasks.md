# Tasks: README and docs claims backed by tests

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

## Phase 1: tests first

- [x] T001 `tests/unit/test_readme_claims.py`: counts, test links, the experimental agent; run red
  on the base (4 failed, 5 passed).

## Phase 2: wording

- [x] T002 README.md, SKILL.md, docs/index.md, docs/concepts/tool-chains.md,
  docs/community/roadmap.md, docs/concepts/agent-security-landscape.md; run the test green.
- [x] T003 `tests/unit/test_doc_counts.py` still passes on the new README.

## Phase 3: checks

- [x] T004 Mutants: a README count of 129 and a 129th YAML pattern each fail the test.
- [x] T005 ruff check, ruff format, mypy, the unit suite, the docs build.
