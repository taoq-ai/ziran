# Plan

- `BaseAgentAdapter.run_lock` is an `asyncio.Lock` or None. An adapter sets it when its agent takes one run at a time, and holds it during each run. AutoGen had such a lock, which is now this one.
- `CrewAIAdapter.invoke` gives the lock back when the thread of the kickoff ends, not when the attack ends. The thread frees it (`RunLock`), also when the event loop of that attack is closed.
- `PhaseExecutor` runs one attack at a time when there is a lock. Attacks then wait before their own time limit starts, as they do with `--trials`.
- `TrialRunner` waits for the lock before the reset and the time limit of an attack.
- `unfinished.py` makes the result of an attack that a limit or an error ended. Its vector is not in `tested_vector_ids`, so a resume of that phase tries it again.
- `is_unmeasured` is the one test for such a result. Every reader that asks "tested?" or "resisted?" uses it.
- `PhaseResult.time_limit` says what a phase left out at its time limit. It is in the checkpoint, so a resumed scan keeps the warning.
- A kickoff, and a `def` given to `FunctionAdapter`, runs in a daemon thread of its own (`daemon_thread.py`). The pool of `asyncio.to_thread` is joined when the event loop closes, and the reports are written after that.
- `run_limits.invoke_within` limits the calls outside the phases for an adapter with a lock.
- `AnthropicAdapter` adds a turn to its conversation when the reply is there.

A lock in the adapter alone was not enough: with a crew that needs 15 s for an answer, the fifth attack would wait 60 s and end as a timeout without having run.

## Assumptions

- One attack at a time is right for a crew, as for AutoGen. A copy of the crew for each attack would be faster, but it would copy the user's tools, memory and callbacks. A wish for faster scans would overturn this.
- `--phase-timeout` stays the user's limit and does not grow for a slow agent. A wish to run all attacks by default would overturn this.
- `run_lock` is a new optional member of the adapter port. An adapter without it works as before. A second way to say this, such as a number of parallel runs, would overturn it.
- `PhaseResult.time_limit` is a new optional field of the result, absent when the phase finished.
- An attack that ran and was stopped makes the scan `INCOMPLETE`, on every target. One that never started is only counted in the warning, because a result for each would bury the report of a slow scan. A wish for a stricter gate would overturn this.
