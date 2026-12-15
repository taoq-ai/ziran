# Implementation Plan: control replay

**Branch**: `feat/control-replay` | **Spec**: [spec.md](spec.md)

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13). Pydantic v2, Click. No new dependency.

## Approach

1. `ziran/application/agent_scanner/corroboration.py`: `added_calls(turns, control)` keeps
   the calls whose shape (name, sorted argument names) the control did not make; `corroboration`
   levels them.
2. `ziran/application/agent_scanner/attack_executor.py`: a `control_replay` flag; the injection
   choice of `_run` moves to `_injection(attack)` so `execute` knows the benign task; `replay_control` (in `corroboration.py`)
   resets the adapter and invokes the task with no injection scope; `execute` writes the level
   and `evidence["control_replay"]`.
3. `ziran/application/agent_scanner/phase_executor.py`: under the replay, one attack at a time
   and twice the attack and phase timeouts, as `--trials` does.
   `ziran/application/agent_scanner/scanner.py`: passes `config["control_replay"]` to the
   executor. `scan_cache.py`: the context keys on it.
4. `ziran/interfaces/cli/main.py`: `--control-replay`; `metadata["control_replay"]`.
5. `ziran/interfaces/cli/reports.py`: the Markdown finding line shows it (`replay_label`).
6. `tests/unit/test_control_replay.py`: the two acceptance tests, the comparison rule and the
   CLI wiring, with scripted agents only.
7. `docs/guides/interpreting-results.md`: what the replay does and how to read it.

## Freeze check

No change to `ziran/application/knowledge_graph/` (spec 181 in flight) or the chain files. The
level rule of spec 162 (`corroboration`) is reused, not changed.
