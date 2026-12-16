# Implementation Plan: flows_to edges from observed tool calls

**Spec**: [spec.md](spec.md)

- `ziran/application/detectors/provenance.py`: extract the change-8 part split as `parts`; the
  payload rule calls it. Pure refactor, held by the existing provenance suites.
- `ziran/application/knowledge_graph/flows.py` (new): `Flow`, `record_flows`, `demonstrations`.
  Trust from `trifecta._legs` (operator overrides and typed summaries included), sinks from
  `keyword_roles & SINKS` (typed metadata roles included) or an `egress` leg, encoded scan
  canaries from `ziran.domain.canary`, paths with `networkx` descendants and
  ancestors on one small graph per run.
- `ziran/application/knowledge_graph/graph.py`: `EdgeType.FLOWS_TO` and `graph.flows`.
- `ziran/application/agent_scanner/result_builder.py`: record the flows, pass the demonstrated
  tools to the blast radius as `called`, pass the demonstrated pairs to `attempts`, add
  `metadata.flows_to`.
- `ziran/application/agent_scanner/chain_planner.py`: `attempts` takes the pairs per vector.
- `ziran/domain/entities/capability.py`: the status descriptions and the `succeeded` status
  (docs/decisions/0002).
- Tests: `tests/unit/application/test_flows_to.py`; fixtures of the blast radius and chain
  status suites gain a recorded flow where they expect `demonstrated`.
- Docs: `docs/concepts/tool-chains.md`.

No new dependency. Cost: one pass over each run's calls per earlier result, linear in the
atoms; runs are short.
