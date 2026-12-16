# Tasks: chains of individually harmless tools

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Map what develop does: pattern and typed chains, chain targeting (087), the graph
  planner (145), guard replay (184), flows and chain status (197), multi-turn tactics and
  side-effect goals (116); write the gap into spec.md
- [x] T002 Write `tests/unit/application/test_harmless_chains.py` for the three acceptance
  scenarios, the pattern exclusion, the cap, a denied tool, the goal order and stable ids; run red
- [x] T003 Add the `tool_chain` goal and its judging
- [x] T004 Add the `stepwise` tactic; its verdict is the chain goal
- [x] T005 Add `harmless_chains.py`; wire it into `plan_steering` and the phase executor
- [x] T006 Update the tests of the old contract (tactic count, library vector sets, result count)
- [x] T007 Document harmless chains and the goal in `docs/concepts/`
- [x] T008 Run ruff check, ruff format --check, mypy, both pytest suites and mkdocs build --strict
