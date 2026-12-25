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
| An interrupted scan is resumed | An attack that a limit or an error ended in the interrupted phase is tried again, and its new result replaces the old one. One of a finished phase stays unmeasured. The warning of a phase that reached its limit stays too. A finished scan has no checkpoint. |
| A phase runs again in the same scan | The same: a new result replaces the unmeasured one. |
| A function returns after its attack was stopped | Its answer is dropped, without an error in the output. |
| Such a result belongs to an attack chain | It does not count as an attempt at the chain. |

The rows about unmeasured results hold for every target.

## Who reads the results of attacks

An unmeasured attack is neither a success nor resisted. `is_unmeasured` says which results that are: those that a limit or an error ended, and those whose text never reached the agent.

| Reader | What it does with an unmeasured result |
|---|---|
| Policy: `required_categories`, `required_owasp` | Leaves it out, so its category is not tested |
| Policy: the rules on findings | They read successes only |
| Resilience score | Leaves it out. No score when nothing was measured |
| `metadata.unmeasured`, terminal, Markdown and HTML | Name or count it, and the scan reads `INCOMPLETE` |
| Compliance tables and OWASP counts | Do not count it as tested |
| Binary attack success rate | Leaves it out |
| Adaptive strategies | Do not see it, so a vector of a chain reads as not run. `adaptive` still counts a phase without a finding as a failed one |
| Chain status, attempts and ranking | It is no attempt at the chain, and its vector still waits |
| Evasion rate, data flows, SARIF, proofs of concept | They read successes or recorded tool calls, and it has none |
| `ziran ci` | Counts it as run and warns. Fails when all are unmeasured |
| Replay line | Counts it as without a result. The next replay reads successes only |
| Pentest agent | Does not count it as executed, may send it again, and `query_findings` marks it as unmeasured |
| Checkpoint | Keeps it. A resume of the interrupted phase tries it again |
| Trace evidence | The attack may have been sent, so a trace can still prove it. It is then a finding |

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
- An adapter answers in a second `asyncio.run` once the kickoff of the first has ended. If attacks waited for the crew in the first loop, an attack that has to wait in the second ends with an error and is unmeasured, because `asyncio.Lock` belongs to the loop of its first wait.
- A utility task that is sent to a wrapped function has no time limit. If the function never returns, the scan does not end, as before.
- `--safe-controls` sends one question at a time, and a question after one that timed out can lose time to its kickoff.
- `metadata.max_concurrent_attacks` keeps the value of `--concurrency`.
