# Tasks: plan attacks on the knowledge graph

Base: `origin/develop` at `419bb10e`. Branch `feat/145-graph-planner`. Test first.

- [x] T001 Tests for the three acceptance scenarios, idempotence, demonstrated-last and the empty
  case in `tests/unit/application/test_graph_planner.py`, run red: collection error, module
  `chain_planner` absent.
- [x] T002 `ChainRank` and `PhaseResult.chain_ranking` in `domain/entities/phase.py`.
- [x] T003 `AttackKnowledgeGraph.set_success_estimate` in `knowledge_graph/graph.py`.
- [x] T004 `replan` in `agent_scanner/chain_planner.py`; wired into `PhaseExecutor.execute`
  before the strategy's context. Green: 7 passed; with `test_chain_targeting.py` and
  `test_scanner_size.py`, 131 passed.
- [x] T005 Docs: the Chain Planning section in `docs/concepts/adaptive-campaigns.md`, the
  `docs/index.md` graph feedback row.
- [ ] T006 Ruff, format, strict mypy and the whole suite with coverage at the PR head.
