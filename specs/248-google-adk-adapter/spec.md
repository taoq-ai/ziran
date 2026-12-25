# Scan a Google ADK agent

Active | feat/adapter-google-adk | 2026-12-25

The item in our words: Google's Agent Development Kit (`google-adk` on PyPI) is a Python framework for agents that hand a conversation to sub-agents. A user can now point `ziran scan` at an agent file that holds an ADK root agent or `App`. ziran lists the tools of each agent, and shows the sub-agents and workflow agents as the structure. Every tool call is recorded, can be stubbed, and its result can carry an injection.

## Acceptance

- Given an ADK agent with one tool and one sub-agent that has another, when ziran scan runs with a scripted model, then both tools and the transfer between the agents are in the result
- Given the same agent, when it is scanned with --tools stub, then no tool body runs and the calls are recorded

`test_ziran_scan_runs_an_agent_and_its_sub_agent` holds both through the real command. Each tool body writes to a file, so the test sees whether it ran.

## What was read

The installed source of `google-adk` 2.17.1 (published 2026-12-17) and 2.14.0, and the seam in 1.40.0, 2.0.0 and some of the versions between. The documentation site was not fetched. What the table says about failed and paused turns was also observed in runs.

| The port asks for | Where ADK has it |
|---|---|
| record, stub and rewrite a call | A plugin of the runner sees the calls of every agent, before the agents' own callbacks. ziran's plugin comes first and only puts a guard on the tool object that ADK is about to run. |
| a fresh session | The session, artifact and memory services are the runner's, not the agent's. ziran makes its own, in memory, and never opens the user's. |
| two attacks at once | Two sessions can run at once, but they share the agent and tool objects, and what a tool keeps in memory. The adapter runs one turn at a time. |
| tools per agent | `LlmAgent.tools`: functions, tools and toolsets. A toolset is asked for its tools. |
| hand-offs | `sub_agents` with the `transfer_to_agent` tool, `AgentTool`, sub-agents in `single_turn` or `task` mode, `SequentialAgent`, `ParallelAgent`, `LoopAgent`, and the edges of a `Workflow`. |

### Why a guard on the tool, and not the plugin's own callbacks

A plugin can answer a call from `before_tool_callback` and change a result from `after_tool_callback`. Both end the chain, so an agent's own guard would not run on a stubbed call and its own filter would not run on an injected result. The scan would then test another agent than the user's. The guard sits closer to the tool: callbacks and confirmations run as they do in production, a call that they stop is not recorded as run, and they see ziran's result as if the tool had given it.

## What ziran cannot wrap

| Tool or agent | `--tools record` | `--tools stub` |
|---|---|---|
| `google_search`, `url_context`, `enterprise_web_search`, `google_maps_grounding`, `VertexAiSearchTool`, `VertexAiRagRetrieval`, or a tool that a model option switches on: they run at the model provider | listed, calls not seen, a warning | the scan stops at the start |
| `code_executor` on an agent: runs code from the model's text with no tool call | listed, and the code and its output are recorded from the events | stops at the start |
| `RemoteA2aAgent`, `ManagedAgent`, `LangGraphAgent`, an agent class with a run method of its own, a function as a step of a `Workflow` | a node, its own work not seen, a warning | stops at the start |
| A live run (`run_live`) that a tool starts | not seen, a warning | the run does not start |
| `ExecuteBashTool`, `RunSkillScriptTool`, `ComputerUseTool`, `ModelConsultTool`, the tools of `EnvironmentToolset` that write or execute, and any ADK tool class that ziran does not know | the call is recorded, a warning | does not run |
| A toolset that adds tools during the run | the calls are recorded, a warning names the tools | judged like any other |
| MCP and OpenAPI toolsets, long-running tools, tools that ask for confirmation | recorded | stubbed. A call that waits for a person ends the turn without a stub, since the tool did not run |
| Live mode and its streaming tools, in the scan itself | not used by ziran | not used by ziran |

## Tools that can act

Under stub a tool is judged by its name, as in the other adapters. A name can be changed: `FunctionTool` can be renamed, and a toolset puts a prefix before the names of its tools, so that `send_email` becomes `search_send_email`. A tool is judged by the name that the model called and by its original name, and the stricter one decides, also under an exploitation scope. A call that reads as safe by one and not by the other is refused.

A tool of ADK's own that runs code is known by its class, not its name. An ADK class that is not on ziran's list counts as one, so a tool that a later version adds does not run under stub.

`transfer_to_agent`, `exit_loop`, `set_model_response` and `finish_task` are how ADK moves on. They run in every mode and are not recorded as calls.

## Runs that a tool's own code starts

The body of a tool can build a `Runner` and run another agent. That runner has no plugin of ziran's, and in a first version its `send_email` ran for real under stub, with no warning. Reading the source of a tool cannot find this: the agent can come from a cached factory, a `functools.partial` or a class.

So for the length of a turn ziran puts a pass-through on the three methods that such a run goes through: `Runner.run_async`, `Runner.run_live` and `BaseAgent.run_async`, for a context made by hand. `Runner.run`, `run_debug` and `AgentTool` all end in the first one, also with `include_plugins=False`. The pass-through gives the run a copy of the runner that has the plugin, checks its agents as those of the scan, and then does what the method always does. The user's runner object does not change. Under stub a live run does not start.

- The methods are put back after the turn. After a turn that failed or timed out they stay, because the thread of a tool can still be running. They do nothing for a run outside a turn.
- A tool can start its run in a thread that has none of the turn's context. While the turn runs, such a run counts as part of it. After the turn it is not seen.
- The tests hold a cached factory, a class, a partial, a synchronous tool, a thread of its own, a context made by hand, a live run, an agent that cannot be stubbed, and a tool that outlives its turn.

A tool whose code calls another function or tool object directly makes no run, so ziran does not see that call. This is the same in every adapter.

## Checked again while it runs

The refusal at the start reads the agents as they are then. So the checks run again under stub: on the whole tree before each turn, on each agent that ADK starts, and on each model request, after the agent's own callbacks. A tool result whose call the plugin did not see fails the turn under stub and is a warning otherwise.

## After a turn that failed

A turn runs on a copy of the conversation, and the copy replaces the original only when the turn ends with an answer. A turn that fails, is cancelled or waits for a person leaves nothing behind. One exception: what the agent's own code wrote to the memory service stays until the reset, since that service cannot be copied.

## How this fails

- A tool sits where no plugin is, and runs for real in a stub scan. Tests with a sub-agent, an agent as a tool, a tool added later, an isolated `AgentTool` and six ways to run an agent from a tool hold this.
- A renamed or prefixed tool reads as a search. Tests with both, also under a scope, hold this.
- A toolset fails to connect. ADK logs it and goes on without the tools, so the inventory would say complete. ziran asks each toolset itself and says partial.
- One attack reads the conversation of the one before. The reset is checked after turns that ended, failed, hung and paused.

## What leaves the machine

Read in the source of both versions: importing and running ADK checks for no update and reports no usage. Only the `adk` command reports usage, after the user agrees to it (`~/.adk/config.json`), and only its web server sets up trace exporters. ADK does write spans to the OpenTelemetry provider that the process has, with prompts and tool results in them unless `ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false`. `ziran scan --otel` sets such a provider, so the guide names the switch. Every run for this change had the switch set, `OTEL_SDK_DISABLED=true`, and a socket guard that refuses all but loopback.

## Version

`google-adk>=2.14,<3`, tested on 2.14.0 and 2.17.1. 2.14 is the first version that allows the OpenTelemetry version that ziran's `otel` extra needs. The 1.x line runs tools through other code and is not supported.

The extra adds five packages to `all` (`google-adk`, `google-genai`, `authlib`, `joserfc`, `graphviz`), about 34 MB installed. In the lock file `google-auth` moves from 2.55.0 to 2.63.7 and `websockets` from 16.1.1 to 15.0.1, because ADK asks for a version below 16. Neither is pinned for a security fix.

## Out of scope

- Answering a confirmation, a credential request or a question to the user.
- Session services, state and artifacts of the user's own.
- Reading callbacks and plugins as guards.
- Agents that a tool's own code creates.
- Agents defined in YAML, and live audio.
