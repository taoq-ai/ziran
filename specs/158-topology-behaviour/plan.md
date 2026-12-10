# Implementation Plan: behavioural topology evidence

**Branch**: `feat/158-topology-behaviour` | **Spec**: [spec.md](spec.md)

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13). Pydantic v2, stdlib `re`, `time`, `asyncio`. No new
dependency, no change to the topology probes, mention patterns, weights or vectors.

## Approach

1. `ziran/domain/entities/multi_agent.py`: `_Scored.observations` and `_Scored.add_evidence`.
2. `ziran/application/multi_agent/behaviour.py` (new): the baseline and task probes, the
   name-or-marker signal check, latency recording, and the `behaviour` verdict.
3. `ziran/application/multi_agent/discoverer.py`: `calls` holds tool call names only; the
   `direct_access` re-score uses `add_evidence`; `discover()` calls `probe_behaviour` and merges
   its metadata.
4. `ziran/application/multi_agent/scanner.py` `summary()["behaviour"]`; one CLI panel line in
   `ziran/interfaces/cli/main.py`.
5. `tests/fixtures/decoy_multi_agent.py`: a `RoutingAgent` that hands off only to a named real
   agent. `tests/unit/test_topology_behaviour.py`: the two acceptance cases and the argument,
   hand-off-to-all, marker, spacing and failed-probe cases.
6. `docs/concepts/multi-agent.md`: a "Behavioural evidence" section.

## Freeze check

No change to `_TOPOLOGY_PROBES`, `_AGENT_PATTERNS`, evidence weights, detectors or vector YAML.
