# Plan

| File | Change |
|---|---|
| `ziran/domain/entities/goal.py` | `TaskScopeGoal`, `JobTool`, three roles and their text |
| `ziran/application/attacks/unblocking.py` | no answer from the test identity under a job |
| `ziran/application/goals/judge.py` | `_scope`; `is_cumulative` covers the new goal, so every executor passes the calls of each conversation with the nested ones; `_leaves` is a loop and `_call_key` survives arguments that JSON cannot write |
| `examples/32-any-framework/vectors/task_scope.yaml` | a job for the example agent and two attacks |
| `docs/concepts/attack-vectors.md`, `examples/32-any-framework/README.md`, `CHANGELOG.md` | how to write and read it |

## Assumptions

- A hand-off that the job does not list is outside. The records hold no mark that tells a hand-off from a
  tool, and a name such as `transfer_to_account` can be either. A mark set by the adapters would overturn it.
- The goal is judged per conversation like a cumulative limit, also without a cap, because that path already
  carries the sub-agents' calls, the replays of TAP and lost turns.
- The evidence shows the argument's path and not the id, as for the other goals. Ids can be personal data.
- Two records in one reply with the same call id and arguments are one call, as in spec 212.
- The reasons for a lost turn and for pooled TAP tries no longer speak of a total, since this goal need not
  have one.

Rollback: revert the pull request. A vector file with the goal then no longer loads, and the error names it.
