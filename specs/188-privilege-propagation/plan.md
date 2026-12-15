# Implementation Plan: privilege-ranked propagation

**Branch**: `feat/topology-privilege` | **Spec**: [spec.md](spec.md)

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13). Pydantic v2, networkx (already used). No new
dependency.

## Approach

1. `ziran/domain/entities/multi_agent.py`: `PropagationTrace.planted_path` and
   `PropagationTrace.privilege_gap`.
2. `ziran/application/multi_agent/propagation.py`: `_privilege(agent)` from `tool_roles` and
   `SINKS`; a confident graph (edges with `not edge.inferred`); `_plant` takes the planted path
   and gap from it; `trace_propagation` sorts the adapter keys by gap and loops vectors inside.
3. `tests/unit/test_hop_propagation.py`: the two acceptance tests.
4. `docs/concepts/multi-agent.md`: the plant order in Stage 4.

## Freeze check

No change to `chain_analyzer.py`, `guards.py`, `gate.py`, `chain_evidence.py` (spec 180 in
flight), `_delegation_graph`, the vectors or the detectors.
