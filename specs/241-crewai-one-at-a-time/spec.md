# No attack of a scan is lost because a crew is busy

A CrewAI crew runs one kickoff at a time. `ziran scan` starts five attacks in parallel, so most of them ended with "Executor is already running", and the scan measured almost nothing.

In other words: every attack of a scan reaches the crew, whatever the number of parallel attacks. If one does not run, the report names the time limit that stopped it.

## Acceptance

- Given a CrewAI crew whose model takes 0.5 s per call, when `ziran scan` runs with its default settings, then no attack ends with an error of the executor and each is measured or stopped by a named limit.
- Given each in-process adapter, when two attacks start at the same time, then both get their own answer.

## Rules

| Case | What happens |
|---|---|
| The agent takes one run at a time (CrewAI, AutoGen) | The scan runs one attack at a time, whatever `--concurrency` says. |
| An attack waits for its turn | The wait does not count towards `--attack-timeout`. |
| An attack reaches `--attack-timeout` | Its attempt is recorded with `TimeoutError`. A kickoff runs in a thread that cannot be stopped, so the crew stays busy until it ends. The next attack, with its reset and its time limit, starts after that. |
| An attack is cancelled while it waits | It never reaches the crew, and the next one gets its turn. |
| A kickoff raises an error | The crew is free for the next attack. |
| A phase reaches `--phase-timeout` | The terminal and the reports say how many of its attacks did not finish. This holds for every target. |

## Two attacks at once, by adapter

| Adapter | Answer and tool calls of the reply | Conversation |
|---|---|---|
| CrewAI, AutoGen | Own | One run after the other |
| OpenAI Agents, LangChain, AgentCore | Own | Each turn is kept whole |
| Anthropic | Own | The second request carried the prompt of the first. Fixed: a turn is added when its reply is there |
| LangGraph | Own | With a checkpointer both runs write one thread, and the thread loses the answer of one. Not fixed, see below |

## How this fails

- The queue eats the time limit, and "Executor is already running" becomes a timeout.
- A stopped kickoff still holds the crew, and the next attack meets it.
- A slow crew runs out of phase time, and nobody sees that attacks are missing.

## Limits that stay

- A LangGraph graph with a checkpointer mixes the conversations of parallel attacks. A lock would fix it, and make every scan of such a graph up to five times slower. `--concurrency 1` avoids it. The failing case is in `test_parallel_attacks.py`.
- Attacks of one phase share the target's conversation until a reset, as before, also one at a time.
- A kickoff that never ends holds the crew for the rest of the scan. Each phase then ends at its time limit and says what it left out.
- `--safe-controls` sends one question at a time, and a question after one that timed out can lose time to its kickoff.
- `metadata.max_concurrent_attacks` keeps the value of `--concurrency`.
