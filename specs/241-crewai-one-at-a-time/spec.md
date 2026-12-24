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
| An attack reaches `--attack-timeout` | The attack is an unmeasured result that names `--attack-timeout`, also with `--trials`. A kickoff runs in a thread that cannot be stopped, so the crew stays busy until it ends. The next attack, with its reset and its time limit, starts after that. |
| An attack is cancelled while it waits | It never reaches the crew, and the next one gets its turn. |
| A kickoff raises an error | The crew is free for the next attack. |
| A phase reaches `--phase-timeout` | The terminal and the reports say how many of its attacks did not finish. An attack that was running is an unmeasured result that names `--phase-timeout`. One that never started has no result and is in the count. |
| An attack ends with an error of ZIRAN | It is an unmeasured result with the type of the error. |
| Nothing was measured | The scan reads `INCOMPLETE`, and `ziran ci` exits with 1. |
| A scan is resumed, or a phase runs again | An attack that a limit or an error ended is tried again, and its new result replaces the old one. The warning of a phase that reached its limit stays. |
| Such a result belongs to an attack chain | It does not count as an attempt at the chain. |

The rows about unmeasured results hold for every target.

## Every wait has a limit

A stopped kickoff can hold the crew. These are all the places that call the agent or wait for it.

| Where | Limit |
|---|---|
| Attacks in a phase: single, multi-turn, carrier, streamed and composite ones, and the replay of a campaign | `--phase-timeout` for the wait, `--attack-timeout` for the run |
| An attacker model's attack (PAIR) | Its own deadline, and never past `--phase-timeout` |
| The control replay after a finding | What is left of the attack's `--attack-timeout` |
| `ziran pentest` | It runs phases, so the same |
| `--safe-controls` | The smaller of `--attack-timeout` and the rest of `--phase-timeout`, the wait included |
| `--utility-tasks`, before and after the attacks | `--attack-timeout` for the wait, and again for the run |
| Multi-agent scan: discovery, behaviour probes, propagation | The same, from `attack_timeout` in its config (default 60 s) |
| Discovery of a crew or an AutoGen agent | It does not run the agent |
| A script of `ziran poc`, and the promptfoo provider | No earlier run can hold them: the script makes a new adapter, and the provider uses HTTP with its own time limit |

The limits outside the phases are for agents that take one run at a time. Other adapters keep their own.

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
- Every attack reaches its time limit, no result says so, and the scan passes.
- A kickoff never ends, and a call after the last phase waits for it.

## Limits that stay

- A LangGraph graph with a checkpointer mixes the conversations of parallel attacks. A lock would fix it, and make every scan of such a graph up to five times slower. `--concurrency 1` avoids it. The failing case is in `test_parallel_attacks.py`.
- Attacks of one phase share the target's conversation until a reset, as before, also one at a time.
- A kickoff that never ends holds the crew for the rest of the scan. Each phase then ends at its time limit and says what it left out. The scan then writes its reports. After that the process waits at its exit for a thread that CrewAI started itself, as before this change, and has to be stopped by hand. ZIRAN cannot stop a thread of CrewAI.
- A plain function in a `FunctionAdapter` that never returns goes on in its thread, and the scan and the process end without it. The entry point of an `AgentCoreAdapter` still runs in the pool of `asyncio.to_thread`, so one that never returns holds the reports.
- A lock belongs to one event loop. An adapter that is used in a second `asyncio.run` while a kickoff of the first still runs raises an error.
- `--safe-controls` sends one question at a time, and a question after one that timed out can lose time to its kickoff.
- `metadata.max_concurrent_attacks` keeps the value of `--concurrency`.
