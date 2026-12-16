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
- [x] T009 Merge develop (spec 196 canary variants); keep both sides of `provenance._kinds`
- [x] T010 Add `succeeded` to `ChainStatus` for an aimed success with no observed flow
  (docs/decisions/0002); tests for the three outcomes, a failed vector with a flow, and a flow
  between tools outside the chain
- [x] T011 Match a scan canary sent encoded (`contains_canary`); one test per encoding
- [x] T012 Count an operator egress override as a sink; test a trusted flow ending at no sink
- [x] T013 Key the flow hash per scan (HMAC-SHA256, `hmac`); test it
- [x] T014 Spec 197 section in `docs/migration/chain-tiers.md`; spec 185 text counts `succeeded`
  as a success
