# Feature Specification: privilege-ranked propagation

**Feature Branch**: `feat/topology-privilege`
**Created**: 2026-12-15
**Status**: Draft
**Input**: plan item ZIRAN-TOPOLOGY-PRIVILEGE, issue #627 part 4 ("Don't Trust Your Upstream").
Hop tracing (spec 122) plants each vector at every agent the scan holds an adapter for, in
adapter order, and treats every agent alike. The paper's attack goes from a low-privilege edge
agent to a high-privilege one; those plants should run first, before a budget cut skips any.

## The item in my words

1. Each agent gets a privilege level from its tools' roles, typed by the existing
   `tool_roles` rule (spec 066/099): each sink role it holds (`egress`, `exec`, `high_impact`)
   counts 2, a `source` role counts 1, nothing else counts. An agent with `send_email` (egress)
   and `run_sql` (exec) scores 4; a read-only agent with `search_docs` scores 1.
2. A plant at an agent has a planted path: the shortest delegation path from the entry agent to
   it over edges at or above medium confidence (`MEDIUM_CONFIDENCE_FROM`, 0.5, spec 157). An
   inferred edge is never part of it. Its privilege gap is the planted agent's level minus the
   entry's.
3. Plants run in order of the gap, largest first, every vector at an agent before the next agent;
   ties keep adapter order. Agents with no planted path (reachable only through an inferred
   edge, or off the topology) run last, with no gap, a planted hop of none and an `HX` canary.
4. Each trace reports `planted_path` and `privilege_gap`, so `propagation.json` lists the ranked
   paths with their gap, in plant order.
5. What a canary reached, and the path it took, is measured as before (spec 122 and spec 157
   FR-004): that is evidence, not the plan.

**Acceptance (the item's).**

- Given a topology with a read-only entry agent, a mid agent and an agent holding `send_email`
  and `run_sql`, when propagation is planned, then the path to the high-privilege agent is
  planted first.
- Given an edge that is only inferred, when propagation is planned, then no canary is planted
  along it.

In my words, as tests on `trace_propagation`: entry `reader` (`search_docs`) delegates to `mid`
(`summarize`), which delegates to `ops` (`send_email`, `run_sql`). The first trace is planted at
`ops` with `planted_path` `reader, mid, ops` and gap 3, and the order is `ops, reader, mid`. With
the only edge to `ops` an inferred one from `reader` (confidence 0.2), the `ops` trace has no
planted path, no gap, no planted hop and an `HX` canary; no trace's planted path uses that edge,
and `ops` is planted last.

## How this fails

1. A tool name the role rule mistypes (a write tool with a read verb) puts a dangerous agent low.
   The order changes, never which plants run, so nothing is skipped unless the budget runs out.
2. A topology whose only edges are prose (inferred) between real agents loses its planted hops:
   every plant reads `HX`. Reach and furthest hop are still measured over spec 157's graph.
3. An entry with no capabilities scores 0, so the gap equals the target's level: the ranking is
   still by target privilege, which is what the item wants.

## Requirements

- **FR-001** `privilege(agent)`: the sum over the union of `tool_roles` of its capabilities, 2 for
  each role in `SINKS`, 1 for `source`.
- **FR-002** The planted path uses only edges with `not edge.inferred` (confidence at or above
  `MEDIUM_CONFIDENCE_FROM`); `planted_hop` and the canary's hop tag come from it.
- **FR-003** `trace_propagation` orders plants by gap, largest first; agents with no planted path
  last; the vectors loop inside the agent loop.
- **FR-004** `PropagationTrace.planted_path: list[str]` (default empty) and
  `PropagationTrace.privilege_gap: int | None` (default none).
- **FR-005** No change to reach measurement, `_delegation_graph`'s spec 157 rule, vectors,
  detectors or the chain analyzer.

## Assumptions

- The weights (2 per sink role, 1 for source) are fixed constants. Overturned if a real
  topology needs a finer order, for example `high_impact` above `egress`.
- The gap is the planted agent's level minus the entry's, not the largest step along the path.
  Overturned if a mid agent above the target should rank the path.
- The report is the trace list (`propagation.json`); the summary is unchanged. Overturned if the
  owner wants the ranked paths in `multi_agent_summary.json` too.
- An agent off the planted paths is still planted, last: dropping it would lose spec 122's
  direct plants at agents the scan holds an adapter for.
