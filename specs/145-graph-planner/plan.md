# Plan: plan attacks on the knowledge graph

Order: tests first (`tests/unit/application/test_graph_planner.py`), then the code.

1. `domain/entities/phase.py`: `ChainRank` (tools, type, severity, successes, failures, estimate,
   reach, impact, payoff, betweenness, demonstrated); `PhaseResult.chain_ranking`, default empty,
   so old checkpoints load.
2. `knowledge_graph/graph.py`: `set_success_estimate(u, v, edge_type, alpha, beta)` writes the
   three attributes on every edge of that type between two nodes.
3. `agent_scanner/chain_planner.py`: `replan(steering, graph, results)` counts results per chain,
   writes pooled counts to the edges, reads `blast_radius` and `get_critical_nodes`, sorts, and
   reorders `steering.vectors`.
4. `agent_scanner/phase_executor.py`: call `replan` before the strategy sees the context, log it,
   store it on the phase result.
5. Docs: `docs/concepts/adaptive-campaigns.md` (a section on chain planning) and the
   `docs/index.md` graph feedback row.

Not edited: `scanner.py` (at its cap), `chain_targeting.py` (which vectors a chain gets),
`adaptive.py` (it already reads `chain_vectors`, now in plan order), `blast_radius.py` (reused as
is).

Rollback: revert the merge commit; code and docs only, the new field defaults to empty.
