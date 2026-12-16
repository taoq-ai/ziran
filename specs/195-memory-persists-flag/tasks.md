# Tasks: declare persistent memory from the CLI

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Read the adapter interface, the scan command, the scan cache and the spec 190 tests
- [x] T002 Write the CLI acceptance tests, the refusal test and the cache key test; run them red
- [x] T003 Add `persistent_memory` to `BaseAgentAdapter`
- [x] T004 Add `--memory-persists` to `ziran scan`; refuse it with `--target`; key the cache on it
- [ ] T005 Document the flag in the CLI reference and the custom-attacks guide
- [ ] T006 Run ruff check, ruff format --check, mypy, both pytest suites and mkdocs build --strict
