# Feature Specification: plan attacks on the knowledge graph

**Feature Branch**: `feat/145-graph-planner`
**Created**: 2026-12-08
**Status**: Active
**Plan item**: ZIRAN-GRAPH-PLANNER (goal G-16)
**Issue**: taoq-ai/ziran#624, parts 1 to 3 (part 4, per-chain status in reports, is ZIRAN-CHAIN-STATUS)

## The promise in our own words

Spec 087 aims vectors at the chains found at discovery, in the analyzer's risk order, and that
order never changes. This branch makes the order a plan the campaign revises.

1. Each chain carries a success estimate: a Beta(1, 1) prior, one success per successful result of
   a vector chain targeting chose for that chain and one failure per failed result. An unmeasured
   result (an error, or outcome `unmeasured`) counts as neither (spec 082). The chain's
   `can_chain_to` edges (consecutive tools) and the `enables` edges from its tools to a finding of
   its vectors carry `success_alpha`, `success_beta` and `success_estimate`. An edge two chains
   cross pools both chains' results.
2. Before each phase and after each one (the scanner's `campaign_context`, so the last phase's
   results reach the edges too), the chains not yet demonstrated (no chosen
   vector succeeded) are ranked by expected payoff: the estimate times the impact. Impact is the
   chain's severity weight (critical 4, high 3, medium 2, low 1) times one plus the number of nodes
   its blast radius reaches, with the operator's `external` and `tags` settings. The best chain's vectors move to the front of the phase; demonstrated
   chains go last.
3. On equal payoff, the chain through the node with the higher betweenness
   (the export's cached, min-max scaled betweenness, which keeps the order of
   `AttackKnowledgeGraph.get_critical_nodes`) goes first. Above `MAX_CENTRALITY_NODES` nodes
   betweenness is not computed and reads 0.
4. Each phase result holds the ranking and its inputs (`PhaseResult.chain_ranking`), and the
   ranking is logged (`chain_ranking`).

Out of scope: per-chain status in reports (ZIRAN-CHAIN-STATUS), new vectors, and any change to
which vectors a chain gets.

## Acceptance scenarios

1. **Given** a target with two undemonstrated chains of different impact and a scripted model,
   **When** a phase runs, **Then** the higher-impact chain's vectors run first, even when the
   analyzer listed the other chain first.
2. **Given** a chain whose vectors failed twice, **When** the next phase is planned, **Then** its
   edge estimate has fallen (1/2 to 1/4) and an untried chain of equal impact ranks above it.
3. **Given** two chains of equal expected payoff, **When** they are ranked, **Then** the chain
   through the higher-betweenness node goes first.

## Assumptions

- Demonstrated means a chosen vector succeeded. The blast radius's demonstrated split needs
  recorded tool calls, which many adapters do not return; vector success is what every campaign
  has. Overturned if ZIRAN-CHAIN-STATUS defines demonstrated otherwise.
- The estimate is recomputed from all results so far at each phase, not incremented, so a resumed
  campaign or a replayed phase never counts a result twice.
- The planner lives in a new `agent_scanner/chain_planner.py`, not in `chain_targeting.py`:
  `chain_targeting.py` is at 340 lines and the 400-line cap leaves no room for it.
- `scanner.py` is at its 750-line cap, so the planner runs from `PhaseExecutor.execute` and from
  `chain_targeting.campaign_context`, which the scanner calls before and after each phase. It
  reorders the shared `ChainSteering.vectors` in place.

## Limits (gate round 1)

- The ranking orders vectors inside the phase the strategy chose; phase choice does not read it.
- `ChainRank.reach` walks from the chain's own tools; the reported blast radius walks from the
  last tool and every chain source ending there, so the two counts can differ.
