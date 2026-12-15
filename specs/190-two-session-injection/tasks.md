# Tasks: two-session injection

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [ ] T001 Read the schema validator, `TacticExecutor`, the executor's `_injection` and the replay
- [ ] T002 Change the schema test and write the two-session scan tests; run them red
- [ ] T003 Allow the block on two-session vectors in `_check_injection`
- [ ] T004 Open the injection scope in session 1 of `TacticExecutor`; pass it from `AttackExecutor`
- [ ] T005 Skip the control replay on a two-session result
- [ ] T006 Add the blocks to the two skill vectors; update the docs
- [ ] T007 Run the tests green; run mutants on the new executor rule
- [ ] T008 Run ruff check, ruff format --check, mypy and both pytest suites
