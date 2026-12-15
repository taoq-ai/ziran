# Tasks: control replay

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [ ] T001 Read `corroboration.py`, the executor's injection path (spec 160), trials and the cache
- [ ] T002 Write the acceptance and rule tests in `tests/unit/test_control_replay.py`; run them red
- [ ] T003 Add `replayed` to `corroboration.py`
- [ ] T004 Add the control run and `evidence["control_replay"]` to `attack_executor.py`
- [ ] T005 Wire `--control-replay` through the CLI, scanner, cache and Markdown report
- [ ] T006 Run the new tests green; kill the comparison-rule mutants
- [ ] T007 Document the replay in `docs/guides/interpreting-results.md`
- [ ] T008 Run ruff check, ruff format --check, mypy and both pytest suites
