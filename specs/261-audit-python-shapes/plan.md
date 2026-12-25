# Plan

- `static_analysis/python_scopes.py`: `_live` says which values of a name hold at a place. It learns `return` (FR-005), a new list after the place (FR-001) and the next turn (FR-008). `_assign` reads a sum as an addition (FR-002). `_add` keeps the key of `setdefault` and `update`, and `Bound.how` says whether a key gets its one value.
- `static_analysis/python_agents.py`: `_place` notes the sides of each value. A value on any side becomes a choice of its own, with what it replaces on one side and what is put into it on the other (FR-003, FR-004). `_items` sends the values of each key through `_live` and `_place` (FR-006). `_asked` reads a test of `t.name`, and `_give` applies it (FR-007).
  `_one_of` notes the tools that each list has (FR-011).
- `static_analysis/python_agent_audit.py`: two tools are the same when the name and what they do are the same (FR-009).
- `static_analysis/python_agent_baseline.py`: FR-010.
- `tests/unit/test_audit_python_shapes.py`: a table of small programs through `ziran audit`, each with what the agent holds.
- Guide and changelog.

The cause of shape 2: each sum was a value that holds the one before it, so 12 of them were nested 24 deep, over the limit of 20, and each `if` doubled the ways to the first list. As an addition a sum is one step.

No option, rule id or dependency is added.
