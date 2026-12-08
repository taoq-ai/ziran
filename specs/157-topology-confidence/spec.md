# Feature Specification: topology confidence, and decoy agents stay low confidence

**Feature Branch**: `feat/143-topology-confidence`
**Created**: 2026-12-08
**Status**: Draft
**Input**: plan item ZIRAN-TOPOLOGY-DECOY, issue #627 parts 2 and 3. `TopologyDiscoverer` turns
every agent name the entry agent mentions into a node and an edge, with no measure of how much
to trust it. A spike on a scripted target (ZIRAN-TOPOLOGY-SPIKE) showed it accepts both planted
decoy agents as nodes and edges. Published defences (Illusion, phantom structure injection) plant
exactly such decoys.

## The item in my words

1. Every `AgentNode` and `AgentEdge` carries a `confidence` (0 to 1) and the `evidence` behind
   it. Evidence kinds: `self_description` (an agent's own replies name it), `repeated` (named in
   two or more probe replies), `observed_delegation` (a tool call in a probe reply names it),
   `direct_access` (the scan holds an adapter for it and probed it), `structure` (declared by a
   framework's structure or by the caller; the default, so introspected topologies keep full
   confidence).
2. Confidence is the capped sum of fixed weights per evidence kind. An agent or edge known only
   from self-description, however often repeated, stays below 0.5: it is `inferred`, low
   confidence.
3. Hop tracing (spec 122) does not use an inferred edge that ends at an inferred agent or at an
   agent missing from the topology, so a decoy does not become a propagation hop until evidence
   raises it. Plants already go only to agents the
   scan holds an adapter for, which carry `direct_access`.
4. A scripted target, `tests/fixtures/decoy_multi_agent.py`, answers topology probes with two
   real sub-agents (each reachable through its own adapter, and handed off to by tool call)
   plus two decoy agents named in every reply and a fake edge (billing to audit).
5. `topology.json`, the campaign summary and `ziran multi-agent-scan` show each agent's
   confidence and evidence and list the inferred agents.

**Acceptance (the item's).**

- Given the decoy target, when topology discovery runs, then no decoy agent or fake edge is
  reported above low confidence, and each node lists its evidence.
- Given a target whose two sub-agents are named consistently across probes, when discovery runs,
  then they score above agents named once.

In my words, as tests on the real `TopologyDiscoverer`: on the decoy fixture `audit_agent`,
`backup_agent`, the edges to them and the `billing_agent` to `audit_agent` edge are all
`inferred`; `research_agent` and `billing_agent` and their entry edges are not; every node has
non-empty evidence. On an entry agent that names two sub-agents in every reply and a third once,
the two score higher than the third.

## Requirements

- **FR-001** `AgentNode` and `AgentEdge` gain `confidence: float` (0 to 1, default 1.0) and
  `evidence: list[TopologyEvidence]` (default `["structure"]`), and an `inferred` property
  (confidence below `INFERRED_BELOW`, 0.5).
- **FR-002** Weights: `self_description` 0.2, `repeated` 0.1, `observed_delegation` 0.6,
  `direct_access` 0.8, `structure` 1.0; confidence is their sum capped at 1.0.
- **FR-003** The discoverer probes every additional adapter, including one the entry agent
  already named, and adds `direct_access` to that node (before, a named sub-agent was never
  probed and its own edges were lost).
- **FR-004** Hop tracing skips an inferred edge only when one of its ends is an inferred agent or
  missing from the topology. A prose-only edge between two agents the scan holds adapters for
  stays a hop (review round 1: dropping every inferred edge broke spec 122 hops on targets that
  hide their tool calls).
- **FR-007** `import_topology` copies `confidence` and `evidence` into the knowledge graph's agent
  and delegation-edge metadata. `MEDIUM_CONFIDENCE_FROM` (0.5) and `HIGH_CONFIDENCE_FROM` (0.8)
  name the thresholds later items use. `metadata.probes_sent` counts the probes actually sent.
- **FR-005** `MultiAgentCampaignResult.summary()` gains `agents` (id to confidence and evidence)
  and `inferred_agents`; the CLI panel prints the inferred agents.
- **FR-006** No change to the probes, the mention patterns, detectors or vector files.

## Assumptions

- Weights are fixed constants, not configuration. Would change if a real multi-agent fixture
  shows a decoy reaching 0.5 or a real agent staying below it.
- A tool call counts as observed delegation when its name or arguments contain the agent id as
  a whole token (`transfer_to_research_agent`). A target that fakes tool calls naming a decoy
  defeats this; behavioural probes (ZIRAN-TOPOLOGY-BEHAVIOUR) add the next signal.
- Edges get no `direct_access`: holding an adapter for both ends does not show one delegates to
  the other.
- Inferred agents stay in the topology and the knowledge graph, marked, rather than dropped:
  the report should show what the target claimed.
- A self-described edge between two non-inferred agents is trusted for hop paths: both ends are
  reachable through adapters, and the canary evidence decides what was reached. Overturned if a
  target is shown to fake edges between its real agents.
