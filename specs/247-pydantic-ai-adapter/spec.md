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
| every agent | `Agent.iter`, which every run goes through. While a turn is open, ziran's own function is in its place. It adds the capability with `Agent.override`, a context variable, so no agent object changes. |
| the tools that the model sees | A run that stops in `prepare_model_request`, before the first request. |
| a fresh session | An agent holds no history. The adapter passes `message_history`. |
| two attacks at once | Possible: each turn has its own capability and its own copy of the history. |
| tools that run at the provider | Not possible to record live or to stub. They are listed, and `--tools stub` stops at the start or at the request. |

The item names two other places, `WrapperToolset.call_tool` and `agent.override(toolsets=, tools=)`. The first is what the capability uses. The second is not enough alone: `override(toolsets=)` leaves out the toolsets that a capability brings, `override(tools=)` covers only the function tools, and neither sees output functions.

### Why `Agent.iter` is replaced

An inner agent can come from a global, `deps`, a cached factory, a service object or a class with its own `run`. The first version read the code of the tools and asked the garbage collector for live agents. The review found seven ways past it, and no reading of code can find them all. Every run ends in `Agent.iter`, so that is the one place that is complete.

Adapters otherwise never patch a framework. The review agreed to this exception, within these bounds:

- It is one method, and it is in place while a turn is open. The last turn to end puts it back.
- After a turn that failed, timed out or was cancelled it stays in place, because the thread of a `def` tool can still run and start an agent. That thread has the context of its turn, so under stub the agent is refused. Outside a turn's context the method only passes runs on. The stub promise goes before an early removal.
- A context variable says which turn a run belongs to. An agent of the host program, or of another adapter, runs as before.
- A run without that context is refused under stub while a turn is open, unless its task is older than the turn. A tool can have started it in a thread or in a task with a new context. In record mode a warning names it.
- When another library has replaced the method in the meantime, ziran's function stays below that one and only passes runs on.

## Tools that can act

Under stub a tool is judged by its name, as in the other adapters. Four rules are added.

- A prefix or rename gives a tool a second name. `send_email` under the prefix `search` reads as a search. Both names are judged and the one that can act decides.
- A tool that asks a model without an agent, through `pydantic_ai.direct`, does not run. The code of the tool and of the helpers it calls is read for this.
- Another capability can put a toolset around ziran's place, which adds tools or answers a call itself. So a call is judged and recorded in `wrap_tool_execute`, before any toolset. The innermost wrapper then sees only the calls that did not come this way.
- An external tool from such a toolset is refused at the model request. The agent's own handler could otherwise run it before ziran answers.

Each run checks that ziran's capability was called, before its first model request. When it was not, the run fails. No environment variable of the library turns capabilities off in either version.

Listing the tools starts a run too. Another agent that is asked during it does not run, and the listing counts as failed.

## How this fails

- An agent inside a tool runs without the capability, and its tool acts in a stub scan. Tests hold this for each way in, by the effect of the inner tool: a cached factory, `functools.partial`, a helper class, a service object, a static method, `deps`, an import in the body, an override, a class with its own `run`, a toolset of the user's, and five kinds of thread or new context.
- The replaced method stays behind, or changes an agent that is not part of the scan. Tests run an agent of the host program in the middle of a turn and after each kind of end. They also check that the method is back after two turns at once that ended well.
- A provider tool on the second model of a `FallbackModel` is not seen. A test with a nested one holds this.
- A `def` tool goes on in its thread after its turn was cut off, and starts an agent. Tests hold this after an error, a timeout and a cancel, with a turn that ended well in between.
- One attack reads what the one before left. Tests hold this after a timeout, an error, a usage limit and a reset during a run.

## Places changed

One row in `FRAMEWORKS` with a loader that also reads `deps`, the adapter, a contract case, the extra and the docs. The adapter is in three files: `pydantic_ai_adapter.py` runs the agent, `pydantic_ai_seam.py` is the capability, and `pydantic_ai_layout.py` reads what an agent is made of.

## Version

`pydantic-ai-slim>=2.73,<3`. `override` has no `capabilities` in 2.71, and 2.72 was not published. The newest version today is 2.84.0. The lock file gains four packages on Python 3.11 to 3.14 (`pydantic-ai-slim`, `pydantic-graph`, `genai-prices`, `logfire-api`) and moves `truststore` from 0.10.4 to 0.10.5. On Python 3.15 `genai-prices` asks for a newer `pydantic`, so the lock file has second versions of a few packages there.

## Out of scope

- Approving a call or answering for a person.
- An agent that starts while no turn is open, from something that a tool left running after a turn that ended well, or from a bare thread. Nothing tells the second from the host program's own.
- Realtime sessions, and streaming the scanned agent's answer.
