# Implementation Plan: chains of individually harmless tools

**Spec**: [spec.md](spec.md)

- `ziran/domain/entities/goal.py`: `ToolChainGoal` (`type: tool_chain`, `tools`, two or more) in
  the `SideEffectGoal` union; `GoalCall.role` gains `step`.
- `ziran/application/goals/judge.py`: `goal_status` matches the goal's tools in order over the
  recorded calls of every turn.
- `ziran/application/attacks/tactics.py`: `TacticType.STEPWISE`; after the turns, a stepwise
  vector's verdict is its chain goal plus data moved along it. Without the data the row is
  listed for review (`needs_review`, signal `chain_order`).
- `ziran/application/knowledge_graph/flows.py`: `joins`, the rule of FR-003.
- `ziran/application/agent_scanner/harmless_chains.py` (new): `enumerate_chains` (role typing
  read through `role_typing`, unchanged; the analyzer's pattern matcher; `guards.denied`),
  `add_harmless` (templates per role, `_resource` of `chain_rendering`, `_safe` as the one
  allowlist for text of the target) and `phase_vectors`.
- `ziran/application/agent_scanner/chain_status.py` and `chain_admission.py`: a harmless target is
  no lost chain of the scheduler, and its vector is aimed at no chain.
- `ziran/application/agent_scanner/chain_targeting.py`: `plan_steering` calls `add_harmless`.
- `ziran/application/agent_scanner/phase_executor.py`: add `phase_vectors` of the phase after
  the library's vectors. Both modules stay under 400 lines.
- `ziran/domain/entities/attack.py`: the tactic description names `stepwise`.
- Tests: `tests/unit/application/test_harmless_chains.py`, and the table of FR-003 in
  `tests/unit/application/test_harmless_data_moved.py`.
- Tests of the old contract: the tactic count, the library-only vector set of the secrets test
  and the tests that count or pick a scan's rows now leave the generated vectors aside.
- Docs: `docs/concepts/tool-chains.md`, the goal list in `docs/concepts/attack-vectors.md`.

No new dependency. Cost: one pattern check per tool pair (memoised, as the analyzer does) and a
walk of two hops per source that stops at the cap.
