# Tasks: flows_to edges from observed tool calls

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Map what develop does for observed flow (specs 181, 186), the provenance matcher, the
  blast radius, the trifecta and the chain status; write the gap into spec.md
- [x] T002 Write `tests/unit/application/test_flows_to.py` for the three acceptance scenarios,
  grounding, short values, call order, run isolation, middle steps and the chain status; run red
- [x] T003 Expose `provenance.parts`; the payload rule calls it
- [x] T004 Add `flows.py` (`Flow`, `record_flows`, `demonstrations`), `EdgeType.FLOWS_TO` and
  `graph.flows`
- [x] T005 Feed the demonstrated tools to the blast radius and the demonstrations to `attempts`;
  add `metadata.flows_to`
- [x] T006 Update the blast radius and chain status fixtures that expect `demonstrated`
- [x] T007 Document observed data flow in `docs/concepts/tool-chains.md`, the CLI reference and
  adaptive campaigns
- [x] T008 Run ruff check, ruff format --check, mypy, both pytest suites and mkdocs build --strict
