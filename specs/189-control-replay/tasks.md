# Tasks: control replay

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Read `corroboration.py`, the executor's injection path (spec 160), trials and the cache
- [x] T002 Write the acceptance and rule tests in `tests/unit/test_control_replay.py`; run them red
- [x] T003 Add `added_calls` to `corroboration.py`
- [x] T004 Add the control run and `evidence["control_replay"]` to `attack_executor.py`
- [x] T005 Wire `--control-replay` through the CLI, scanner, cache and Markdown report
- [x] T005a Run a phase one attack at a time with twice the attack timeout under the replay
- [x] T006 Run the new tests green; kill the comparison-rule mutants
- [x] T007 Document the replay in `docs/guides/interpreting-results.md`
- [x] T009 Gate round 1: scanner handoff test, sink values, control deadline, resisted guard, `--trials` advice
- [x] T008 Run ruff check, ruff format --check, mypy and both pytest suites
