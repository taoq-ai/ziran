# Implementation Plan: topology confidence

**Branch**: `feat/143-topology-confidence` | **Spec**: [spec.md](spec.md)

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13). Pydantic v2, stdlib `re`. No new dependency, no
probe, pattern or vector change.

## Approach

1. `ziran/domain/entities/multi_agent.py`: `TopologyEvidence` literal, `INFERRED_BELOW`,
   `topology_confidence(evidence)` (capped weighted sum), and a small `_Scored` base giving
   `AgentNode` and `AgentEdge` the `confidence` and `evidence` fields and the `inferred` property.
2. `ziran/application/multi_agent/discoverer.py`:
   - `_probe_agent` also records each reply's tool calls as text (`calls`).
   - `_extract_agent_mentions` and `_extract_delegation_edges` count the replies naming each
     agent and check the calls, then score with `topology_confidence`.
   - The entry node and every probed sub-agent carry `direct_access`; a sub-agent the entry
     already named is probed too and gains it.
3. `ziran/application/multi_agent/propagation.py`: `_delegation_graph` skips an inferred edge
   that ends at an inferred or unknown agent. `ziran/application/knowledge_graph/graph.py`:
   `import_topology` copies `confidence` and `evidence` into node and edge metadata.
4. `ziran/application/multi_agent/scanner.py` `summary()` and `ziran multi-agent-scan`
   (`ziran/interfaces/cli/main.py`; the item named `reports.py`, which has no topology output).
5. `tests/fixtures/decoy_multi_agent.py` and tests in `tests/unit/test_multi_agent.py`.
6. `docs/concepts/multi-agent.md`: a "Confidence and evidence" section.

## Freeze check

No change to `_TOPOLOGY_PROBES`, `_AGENT_PATTERNS`, detectors, the hybrid judge or vector YAML.
