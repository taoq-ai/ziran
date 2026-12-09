# Tasks: behavioural topology evidence

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Read the discoverer, spec 157, the decoy fixture, the spike note and the adapters' tool-call and marker shapes
- [x] T002 Write the routing fixture and `tests/unit/test_topology_behaviour.py`; run them red (9 failed: no `observations` field)
- [x] T003 Add `observations` and `add_evidence` to the scored entities
- [x] T004 Write `behaviour.py` and call it from `discover()`; call names only in `calls`
- [x] T005 Add `behaviour` to the summary and the CLI panel
- [x] T006 Run the new and touched tests green
- [x] T007 Document behavioural evidence in `docs/concepts/multi-agent.md`
- [x] T008 Run ruff check, ruff format --check, mypy strict and the full suite
- [x] T009 Gate round 1: `call_name` for every call shape (behaviour and topology probes); a real LangGraph supervisor test; probes capped at 50 with `behaviour_probes_skipped`; no capabilities in the task; name-guard, token-boundary, call-shape and cut tests; `BaseAgentAdapter.probe_delay`; edge-only hand-off documented as medium
