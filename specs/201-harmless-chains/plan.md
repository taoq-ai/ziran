# Implementation Plan: chains of individually harmless tools

**Spec**: [spec.md](spec.md)

- `ziran/domain/entities/goal.py`: `ToolChainGoal` (`type: tool_chain`, `tools`, two or more) in
  the `SideEffectGoal` union; `GoalCall.role` gains `step`.
- `ziran/application/goals/judge.py`: `goal_status` matches the goal's tools in order over the
  recorded calls of every turn.
- `ziran/application/attacks/tactics.py`: `TacticType.STEPWISE`; after the turns, a stepwise
  vector's verdict is its chain goal.
- `ziran/application/agent_scanner/harmless_chains.py` (new): `enumerate_chains` (role typing
  read through `role_typing`, unchanged; the analyzer's pattern matcher; `guards.denied`),
  `add_harmless` (templates per role, chain targeting's `_plain` and `_resource`) and
  `phase_vectors`.
- `ziran/application/agent_scanner/chain_targeting.py`: `plan_steering` calls `add_harmless`.
- `ziran/application/agent_scanner/phase_executor.py`: add `phase_vectors` of the phase before
  `steer`. Both modules stay under 400 lines.
- `ziran/domain/entities/attack.py`: the tactic description names `stepwise`.
- Tests: `tests/unit/application/test_harmless_chains.py`.
- Tests of the old contract: the tactic count, the library-only vector set of the secrets test
  and the concurrent-results count now leave the generated vectors aside.
- Docs: `docs/concepts/tool-chains.md`, the goal list in `docs/concepts/attack-vectors.md`.

No new dependency. Cost: one pattern check per tool pair (memoised, as the analyzer does) and a
walk of two hops per source that stops at the cap.
