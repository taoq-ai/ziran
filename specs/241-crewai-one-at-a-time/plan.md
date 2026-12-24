# Plan

- `BaseAgentAdapter.run_lock` is an `asyncio.Lock` or None. An adapter sets it when its agent takes one run at a time, and holds it during each run. AutoGen had such a lock, which is now this one.
- `CrewAIAdapter.invoke` gives the lock back when the thread of the kickoff ends, not when the attack ends.
- `PhaseExecutor` runs one attack at a time when there is a lock. Attacks then wait before their own time limit starts, as they do with `--trials`.
- `TrialRunner` waits for the lock before the reset and the time limit of an attack.
- `PhaseExecutor` adds a warning to the result when a phase reaches its time limit.
- `AnthropicAdapter` adds a turn to its conversation when the reply is there.

A lock in the adapter alone was not enough: with a crew that needs 15 s for an answer, the fifth attack would wait 60 s and end as a timeout without having run.

## Assumptions

- One attack at a time is right for a crew, as for AutoGen. A copy of the crew for each attack would be faster, but it would copy the user's tools, memory and callbacks. A wish for faster scans would overturn this.
- `--phase-timeout` stays the user's limit and does not grow for a slow agent. A wish to run all attacks by default would overturn this.
- A phase limit gives a warning and does not make the scan `INCOMPLETE`, so no gate changes. A wish for a stricter gate would overturn this.
