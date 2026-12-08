# Tasks: topology confidence

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Read the discoverer, the topology entities, hop tracing, the scanner summary and the spike probe
- [x] T002 Write `tests/fixtures/decoy_multi_agent.py` and the confidence tests; run them red (5 failed: no `evidence`/`confidence` fields, decoy edge in the hop graph, no `inferred_agents`)
- [x] T003 Add `TopologyEvidence`, `topology_confidence` and the scored fields to the entities
- [x] T004 Score mentions and edges in the discoverer; probe every additional adapter
- [x] T005 Skip inferred edges in hop tracing
- [x] T006 Show confidence, evidence and inferred agents in the summary and the CLI
- [x] T007 Run the new and touched tests green
- [x] T008 Document confidence and evidence in `docs/concepts/multi-agent.md`
- [x] T009 Run ruff check, ruff format --check, mypy strict and the full suite
- [x] T010 Review round 1: keep prose-only edges between real agents as hops; exact confidence asserts and the once-named re-score test; confidence and evidence in the knowledge graph; threshold constants; `probes_sent` counts probes sent; spec renumbered 143 to 157
