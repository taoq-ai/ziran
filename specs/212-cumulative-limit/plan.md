# Plan

- `ziran/domain/entities/goal.py`: `cumulative_limit` on `LimitBreachGoal`; `amount`, `total` and
  `limit` on `GoalCall`, left out of the dump when unset so other goals' evidence keeps its keys; the
  report line.
- `ziran/application/goals/judge.py`: `_cumulative` keeps a running total and an upper bound per
  conversation. `goal_status` takes `starts`, the turns that begin a conversation. `judge_goal`
  works them out from the vector and the result, and checks for a lost turn.
- `ziran/application/attacks/campaign.py`: for a cumulative limit `_judged` reads the branch in both
  kinds of session, uses the replayed calls, and an unmeasured branch is kept over a passed one.
- Docs, the negotiation example and its tests.

The reports, the gate and SARIF read `goal_rows`, so they need no change. `scanner.py` and
`phase_executor.py` are not touched.
