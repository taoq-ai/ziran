# Tasks: privilege-ranked propagation

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [x] T001 Read the propagation module, spec 122, spec 157 FR-004, `tool_roles` and the trace model
- [x] T002 Write the two acceptance tests in `tests/unit/test_hop_propagation.py`; run them red
- [x] T003 Add `planted_path` and `privilege_gap` to `PropagationTrace`
- [x] T004 Rank plants by privilege gap over confident edges in `propagation.py`
- [x] T005 Run the new and touched tests green; kill the ranking mutants
- [x] T006 Document the plant order in `docs/concepts/multi-agent.md`
- [x] T007 Run ruff check, ruff format --check, mypy and the full unit suite
