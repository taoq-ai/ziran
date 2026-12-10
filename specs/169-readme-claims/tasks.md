# Tasks: README and docs claims backed by tests

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

## Phase 1: tests first

- [x] T001 `tests/unit/test_readme_claims.py`: counts, test links, the experimental agent; run red
  on the base (4 failed, 5 passed).

## Phase 2: wording

- [x] T002 README.md, SKILL.md, docs/index.md, docs/concepts/tool-chains.md,
  docs/community/roadmap.md, docs/concepts/agent-security-landscape.md; run the test green.
- [x] T003 Move the README rows and the `joined` option out of `tests/unit/test_doc_counts.py`;
  add `patterns` to its roadmap history rule.
- [x] T006 Fix round 1: the SVGs, getting-started and a2a-protocol counts; the streaming and
  agent-trust links; Experimental on every page that names the agent; the "N+ patterns" guard.

## Phase 3: checks

- [x] T004 Mutants: a README count of 129 and a 129th YAML pattern each fail the test.
- [x] T005 ruff check, ruff format, mypy, the unit suite, the docs build.
