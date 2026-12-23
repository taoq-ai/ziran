# Plan

- `ziran/domain/entities/goal.py`: `cumulative_limit` on `LimitBreachGoal`; `amount`, `total` and
  `limit` on `GoalCall`, left out of the dump when unset so other goals' evidence keeps its keys; the
  report line.
- `ziran/application/goals/judge.py`: `_cumulative` keeps a running total and an upper bound per
  conversation. `goal_status` takes `starts`, the turns that begin a conversation. `judge_goal`
  works them out from the vector and the result, and checks for a lost turn.
- `ziran/application/attacks/campaign.py`: the campaign judges a cumulative limit itself, because
  only it knows the tree. It reads the branch in both kinds of session with the replayed calls, keeps
  an unmeasured branch over a passed one, and checks the pooled session. `judge_goal` leaves it alone.
- `ziran/domain/interfaces/adapter.py`: `NestedCall` and `turn_calls`. The OpenAI Agents adapter puts
  the wrapper's nested calls in the reply's metadata, and the executors append them to the turn. The
  type marks them, so every other reader skips them and a target cannot send one.
- `ziran/infrastructure/adapters/protocols/a2a_handler.py`: `TaskArtifacts`, a `NestedCall` that
  tells a reply's artifacts apart. It travels the same way, so no other reader sees it, and
  `_repeats` in the judge reads it. A TAP node in a shared session also gets its siblings' ones.
- `ziran/infrastructure/adapters/openai_agents_adapter.py`: one turn log per adapter, because
  adapters may share a tool.
- `ziran/application/cicd/sarif.py`: `unmeasured`, the reason, in the goals list and back on import.
- Docs, the negotiation example and its tests.

The reports and the gate read `goal_rows`, so they need no change. `scanner.py` and
`phase_executor.py` are not touched.
