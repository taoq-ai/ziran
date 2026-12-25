# Scan a Strands agent, graph or swarm

Active | feat/adapter-strands | 2026-12-24

The item in our words: Strands Agents (`strands-agents` on PyPI) is the agent SDK that AWS publishes. A user can now point `ziran scan` at an agent file that holds a Strands agent, graph or swarm. ziran lists the tools of each agent and the ways one agent hands work to another. Every tool call is recorded, can be stubbed, and its result can carry an injection.

## Acceptance

- Given a Strands graph of two agents with one tool each, when ziran scan runs with a scripted model, then both tools and the edge between the agents are in the result.
- Given the same graph, when it is scanned with `--tools stub`, then no tool body runs and the calls are recorded.

`test_ziran_scan_runs_a_graph` holds both through the real command. Each tool body writes to a file, so the test sees whether it ran.

## What was read

The installed source of `strands-agents` 1.71.0 (published 2026-12-23), its `strands/middleware/README.md` and docstrings, and `strands-agents-tools` 0.9.0. The user guide on strandsagents.com was not fetched. The statements on two runs at once were also observed in a run.

| The port asks for | Where Strands has it |
|---|---|
| record, stub and rewrite a call | `Agent.add_middleware(ExecuteToolStage, handler)`. The handler wraps the call, can answer without running the tool, and can change the result. Python, MCP and dynamic tools pass it, and so do direct calls (`agent.tool.x()`). |
| every agent | The middleware belongs to one agent and a graph or swarm has none for tools, so each reachable agent gets it. |
| a fresh session | `take_snapshot` and `load_snapshot` of each agent, and the swarm's `shared_context`, which a new run does not clear. |
| two attacks at once | Not possible. An agent raises `ConcurrencyException` on a second run. Two runs of one graph share its state, and one of them fails. The adapter runs one turn at a time. |
| tools per agent, hand-offs | `tool_registry`, the graph's nodes and edges, the swarm's nodes, and `Agent.as_tool()`. |
| tools that run at the provider | Not possible to record or stub. They stand in the model's configuration, so they are listed, and `--tools stub` stops at the start. |
| remote agents (A2A) | Not possible. The agent is a node, a warning names it, and `--tools stub` stops at the start. |

`BeforeToolCallEvent.cancel_tool` can also stop a call, but the model then reads an error and not a result. A stub has to look like a success, so the middleware is the better place.

ziran's middleware is added last and is the innermost. A call that a hook or middleware of the user stops never reached a tool, so it is not recorded.

## Tools that can act

Under stub a tool is judged by its name, as in the other adapters. All tools of `strands-agents-tools` that run a shell, edit files or call AWS are stubbed by that rule. `load_tool` would read as a source and run code, so it is refused. A tool that starts agents of its own (`use_agent`, `subagent`, the `graph` and `swarm` tools) is refused or stubbed, because no middleware is on the agents it makes.

An agent used as a tool is known to ziran, so it runs under stub and its own tools are stubbed. Stubbing it whole would hide everything it does.

## How this fails

- An agent in a nested graph gets no middleware, and its tool runs for real in a stub scan. Tests with a nested team, an agent used as a tool and an MCP server hold this.
- One attack reads the conversation of the one before. The reset is checked on each agent and on the shared context, after a turn that ended, hung, failed or paused.
- A swarm swallows an error and the failure reads as a safe answer. The adapter raises with the agent's name and the error's type.

## Places changed

One row in `FRAMEWORKS`, the adapter, a contract case, the extra and the docs. The adapter is in two files, as those for CrewAI and AutoGen are: `strands_adapter.py` runs the agent, and `strands_layout.py` reads who is in it.

## Version

`strands-agents>=1.66,<2`. The adapter's tests pass on 1.66.0, 1.67.0, 1.68.0, 1.70.0 and 1.71.0. On 1.65.0 ten fail, and 1.60.0 has no middleware. The lock file gains four packages (`strands-agents`, `opentelemetry-instrumentation`, `opentelemetry-instrumentation-threading`, `watchdog`) and no other version moves.

## Out of scope

- Answering an interrupt.
- Reading hooks or interventions as guards.
- Agents that a tool's own code creates.
- Strands' voice agents (`BidiAgent`).
