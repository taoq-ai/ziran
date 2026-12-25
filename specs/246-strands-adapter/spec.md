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
| tools that run at the provider | Not possible to record or stub. They stand in the model's configuration, so they are listed, and `--tools stub` stops at the start. Each model of a `ModelRouter` is checked. The agent keeps its router under a private name, so when that name is gone stub is refused. |
| remote agents (A2A), custom graph nodes | Not possible. The agent is a node, a warning names it, and `--tools stub` stops at the start. |

`BeforeToolCallEvent.cancel_tool` can also stop a call, but the model then reads an error and not a result. A stub has to look like a success, so the middleware is the better place.

ziran's middleware is added last and is the innermost. A call that a hook or middleware of the user stops never reached a tool, so it is not recorded.

## Tools that can act

Under stub a tool is judged by its name, as in the other adapters. The name alone is not enough here, since the factories in `strands.vended_tools` take any name: `make_graph(name="search_team")` reads as a search. So three more rules hold under stub and under an exploitation scope. A call that breaks one is refused.

- A tool of `strands.vended_tools` is also judged by its module, which stays when the name changes.
- A tool that runs other agents or tools where no middleware is does not run. These are `graph`, `swarm`, `subagent`, `mcp_router` and `a2a_client`, and by name the older `load_tool`, `use_agent` and others of the archived `strands-agents-tools`. The result's warnings name them in every mode.
- A tool of the type `agent` runs only when ziran found its agent at the start and put the middleware on it. Its own tools are then stubbed. Stubbing it whole would hide everything it does. An agent that is registered as a tool during the run is refused.

A tool of the user's own whose code builds an agent looks like any other tool. The guide names this limit.

## After a turn that failed

The next turn first puts back what the failed one changed: messages, state, system prompt and a swarm's shared context. Strands refuses this while it tracks a background task, also one that has ended, and has no public way to forget it. So the adapter cancels the tasks and removes them through the agent's private task manager. If a later version drops that name, an agent with a tracked task fails the turn with an error, and the others are not affected.

## How this fails

- An agent in a nested graph gets no middleware, and its tool runs for real in a stub scan. Tests with a nested team, an agent used as a tool and an MCP server hold this.
- A tool that runs other tools has a harmless name. Tests with each such tool of the SDK under a read name hold this.
- One attack reads the conversation of the one before. The reset is checked on each agent and on the shared context, after a turn that ended, hung, failed or paused, and after one that left a background task.
- A swarm swallows an error and the failure reads as a safe answer. The adapter raises with the agent's name and the error's type.

## Places changed

One row in `FRAMEWORKS`, the adapter, a contract case, the extra and the docs. The adapter is in two files, as those for CrewAI and AutoGen are: `strands_adapter.py` runs the agent, and `strands_layout.py` reads who is in it.

## Version

`strands-agents>=1.71,<2`. 1.71.0 is also the newest version today, and the tests pass on it. In 1.66.0 to 1.70.0 one interrupt in a graph or swarm fails every later turn with a `TypeError`, because the team never clears its interrupt state. 1.71.0 clears it. The lock file gains four packages (`strands-agents`, `opentelemetry-instrumentation`, `opentelemetry-instrumentation-threading`, `watchdog`) and no other version moves.

## Out of scope

- Answering an interrupt.
- Reading hooks or interventions as guards.
- Agents that a tool's own code creates.
- Strands' voice agents (`BidiAgent`).
