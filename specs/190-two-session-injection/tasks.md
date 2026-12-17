# Tasks: two-session injection

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Read the schema validator, `TacticExecutor`, the executor's `_injection` and the replay
- [x] T002 Change the schema test and write the two-session scan tests; run them red
- [x] T003 Allow the block on two-session vectors in `_check_injection`
- [x] T004 Open the injection scope in session 1 of `TacticExecutor`; pass it from `AttackExecutor`
- [x] T005 Skip the control replay on a two-session result
- [x] T006 Add the blocks to the two skill vectors; update the docs
- [x] T007 Run the tests green; run mutants on the new executor rule
- [x] T008 Run ruff check, ruff format --check, mypy and both pytest suites
