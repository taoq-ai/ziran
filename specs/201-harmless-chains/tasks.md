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
- [x] T009 Merge develop: keep both sides of the goal, judge and tactic lists; keep harmless chains
  out of the priors, the scheduler and its lost chains
- [x] T010 Put the text of the target through one allowlist (FR-007), one test per field and one
  over every text field of a capability; run red first
- [x] T011 Make only a demonstrated chain a finding (FR-003): calls in order without data are
  listed for review; run red first
- [x] T012 Decide by one rule whether data moved (FR-003): write its table of cases as a test and
  run it red, then the rule; keep a tool without a name and an argument that is no JSON value from
  stopping a scan
- [x] T013 Add to that table the forms in which the shipped adapters record an answer and an error,
  and texts that are words alone; run it red, then let only a text that can be recognised count
- [x] T014 Add the forms in which they record the answer of an MCP tool, and half an emoji in every
  place a target fills; run it red, then read the text of such an answer and clean the evidence once
