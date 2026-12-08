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
- [x] T006 Ruff, format and strict mypy clean at `6cfbf70`; the whole suite with coverage on the
  same code (`fd6283e`): 6,291 passed, 5 skipped, coverage 94.82%.
- [x] T007 Gate round 1 (`fff76eb`, quality and arch FIX): unmeasured results skipped
  (`trials._measured`); `campaign_context` replans so the last phase reaches the edges;
  betweenness from the export cache; blast radius with the operator's settings; the export cache
  dropped only on a changed estimate. Tests: earlier failures through `PhaseExecutor`, timeouts
  leave the prior, a one-phase campaign's edges, the phase graph state, reach and severity apart.
  13 passed; whole suite at `447f6c5`: 6,297 passed, 5 skipped; ruff, format, strict mypy clean.
- [x] T008 Round 1 mutants in a `git worktree add` copy: 7 of 8 killed (measured filter,
  after-phase replan, cache invalidation, `[]` for the results, severity, reach, betweenness);
  dropping the operator's blast radius settings survives (no override test).
- [x] T009 Gate round 2 (`137248e`, quality FIX): a test that the operator's `external` setting
  changes reach and impact (0 and 4.0 to 1 and 8.0); a test that an unchanged estimate keeps the
  export cache; `ChainRank.payoff` rejects infinity. 16 passed.
