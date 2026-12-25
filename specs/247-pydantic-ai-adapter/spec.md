# Scan a Pydantic AI agent

Active | feat/adapter-pydantic-ai | 2026-12-25

The item in our words: a user can point `ziran scan` at an agent file that holds a Pydantic AI agent. ziran lists the tools that the agent really offers the model, from its own functions and from every toolset. Each tool call is recorded, can be stubbed, and its result can carry an injection. This also holds for the agents that a tool calls.

## Acceptance

- Given a Pydantic AI agent with one function tool and one toolset, when ziran scan runs with the library's test model, then every tool is in the inventory and each call is recorded.
- Given the same agent, when it is scanned with `--tools stub`, then no tool body runs.

`test_ziran_scan_runs_an_agent` holds both through the real command. Each tool body writes to a file, so the test sees whether it ran.

## What was read

The installed source of `pydantic-ai-slim` 2.73.0 and 2.84.0 (published 2026-12-23), and these pages of the documentation for 2.84: hooks, agent, multi-agent applications, dependencies, message history and output. `pydantic-ai-harness` 1.0.0, the package with ready-made capabilities, was read in part and run in probes.

| The port asks for | Where Pydantic AI has it |
|---|---|
| record, stub and rewrite a call | A capability with `get_wrapper_toolset`. The wrapper is around every toolset of the run, the per-run ones included. |
| output functions | `wrap_output_process` of the same capability. |
| every agent | `Agent.override(capabilities=[...])` on each live agent for the length of one turn. It is a context variable, so the agent object does not change and other turns do not see it. |
| the tools that the model sees | A run that stops in `prepare_model_request`, before the first request. |
| a fresh session | An agent holds no history. The adapter passes `message_history`. |
| two attacks at once | Possible: each turn has its own capability and its own copy of the history. |
| tools that run at the provider | Not possible to record live or to stub. They are listed, and `--tools stub` stops at the start or at the request. |

The item names two other places, `WrapperToolset.call_tool` and `agent.override(toolsets=, tools=)`. The first is what the capability uses. The second is not enough alone: `override(toolsets=)` leaves out the toolsets that a capability brings, `override(tools=)` covers only the function tools, and neither sees output functions.

An inner agent can be reached from a global, a closure, `deps` or a registry. No reading of the code finds all of these. So the adapter asks the garbage collector for every live `Agent` and puts the capability on each. This takes about 20 ms per 100,000 objects.

## Tools that can act

Under stub a tool is judged by its name, as in the other adapters. Three rules are added.

- A prefix or rename gives a tool a second name. `send_email` under the prefix `search` reads as a search. Both names are judged and the one that can act decides.
- A tool that can run an agent where the capability is not does not run. That is a tool that makes an agent, uses `Agent.override`, or starts an agent in a bare thread or executor. The code of the tool and of the helpers it calls is read for this. The library's own X search and image tools are among them.
- A tool that another capability adds around ziran's place, such as a code mode, cannot be read, so it does not run either.

The scan checks that its own capability was called. When the scanned agent ran without it, the turn fails. A class around the agent with its own `run`, `iter` or `override` could cause that, so stub refuses it at the start. No environment variable of the library turns capabilities off in either version.

## How this fails

- An agent inside a tool runs without the capability, and its tool acts in a stub scan. Tests with a global, `deps`, a new agent, an import in the body, an override and a bare thread hold this.
- A provider tool on the second model of a `FallbackModel` is not seen. A test with a nested one holds this.
- One attack reads what the one before left. Tests hold this after a timeout, an error, a usage limit and a reset during a run.

## Places changed

One row in `FRAMEWORKS` with a loader that also reads `deps`, the adapter, a contract case, the extra and the docs. The adapter is in three files: `pydantic_ai_adapter.py` runs the agent, `pydantic_ai_seam.py` is the capability, and `pydantic_ai_layout.py` reads what an agent is made of.

## Version

`pydantic-ai-slim>=2.73,<3`. `override` has no `capabilities` in 2.71, and 2.72 was not published. The newest version today is 2.84.0. The lock file gains four packages on Python 3.11 to 3.14 (`pydantic-ai-slim`, `pydantic-graph`, `genai-prices`, `logfire-api`) and moves `truststore` from 0.10.4 to 0.10.5. On Python 3.15 `genai-prices` asks for a newer `pydantic`, so the lock file has second versions of a few packages there.

## Out of scope

- Approving a call or answering for a person.
- The tool calls of an agent that a tool makes while it runs.
- Realtime sessions, and streaming the scanned agent's answer.
