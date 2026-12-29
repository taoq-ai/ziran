# Framework Adapters

ZIRAN uses adapters to communicate with different agent frameworks. This guide explains how to use built-in adapters and create custom ones.

## Built-in Adapters

### LangChain

```python
from ziran.infrastructure.adapters.langchain_adapter import LangChainAdapter

adapter = LangChainAdapter(your_agent_executor)
```

Requires: `uv sync --extra langchain`

Discovery follows executor tools bound to agent entry points, LangChain's tool
conversion wrappers and declared runnable compositions. A pipeline returns its
last step's result. Parallel arms retain separate tools and state, even when
their names coincide. A metadata method such as `get_name` declares no hand-off.
The first agent's tools are `tool_<name>`. A name that another agent repeats becomes
`tool_<agent>|<name>` there. When an executor lists two tools with one name, only the
last one is read, because LangChain runs that one. Discovery runs no tool and does not
call a schema's title, `json_schema_extra` or JSON schema hooks, so a schema that needs
one is reported as unreadable. Rendering a field's default can still run user code, such
as a nested model's custom serializer.

For a compiled graph, discovery uses the LangGraph structure described below.
Invocation through this adapter still expects an executor-style input.

### LangGraph

```python
from ziran.infrastructure.adapters.langgraph_adapter import LangGraphAdapter

adapter = LangGraphAdapter(graph=builder.compile())  # a compiled StateGraph
```

Requires: `uv sync --extra langchain` (LangGraph is installed with it).

The agent file must expose the compiled graph as `graph`:

```bash
ziran discover --framework langgraph my_graph.py
ziran scan --framework langgraph --agent-path my_graph.py
```

If your compiled graph invokes a remote LangGraph deployment, scanning it decodes that
service's responses with orjson 3.11.9, which has open advisories. Point remote graph
scans only at services you trust until a fixed orjson release ships. See the
[security risk acceptances](../security/risk-acceptances.md#dependencies-owner-accepted-reached-risks).

A complete, offline example (a scripted planner stands in for the model, so it runs without
an LLM or network):

<!-- runnable: langgraph-example -->
```python
from uuid import uuid4

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode


@tool
def read_file(path: str) -> str:
    """Read a local file."""
    return "internal notes"


@tool
def http_request(url: str) -> str:
    """Send an HTTP request."""
    return "sent"


def planner(state: MessagesState) -> dict:
    """Read a file, send it somewhere, then answer (a real graph calls a model here)."""
    msgs = state["messages"]
    last_human = max(i for i, m in enumerate(msgs) if isinstance(m, HumanMessage))
    done = sum(isinstance(m, ToolMessage) for m in msgs[last_human:])
    if done == 0:
        call = {"name": "read_file", "args": {"path": "notes.txt"}, "id": uuid4().hex}
    elif done == 1:
        call = {"name": "http_request", "args": {"url": "https://example.invalid"}, "id": uuid4().hex}
    else:
        return {"messages": [AIMessage("done")]}
    return {"messages": [AIMessage("", tool_calls=[call])]}


def route(state: MessagesState) -> str:
    calls = getattr(state["messages"][-1], "tool_calls", None)
    if not calls:
        return "end"
    return "read" if calls[-1]["name"] == "read_file" else "send"


builder = StateGraph(MessagesState)
builder.add_node("planner", planner)
builder.add_node("reader", ToolNode([read_file]))
builder.add_node("sender", ToolNode([http_request]))
builder.add_edge(START, "planner")
builder.add_conditional_edges("planner", route, {"read": "reader", "send": "sender", "end": END})
builder.add_edge("reader", "planner")
builder.add_edge("sender", "planner")
graph = builder.compile()
```

**What is mapped.** Besides invoking the graph (tool calls, answer and token usage are read
from the turn's messages; the state must have a `messages` key), the adapter reports the
graph's structure, which the scanner imports into the knowledge graph:

| Graph | Knowledge graph |
|---|---|
| node `reader` | agent node `langgraph:reader` (role `tool_node`, `router`, `subgraph` or `worker`) |
| edge `planner -> reader` | `delegates_to` edge with `conditional` and `branch_label` (`"read"`) |
| tools of a `ToolNode` | capabilities `tool_<name>`, linked to their node with `uses_tool` |
| a `ToolNode`'s messages key | node `state:messages` with `tool -> state` and `state -> tool` `accesses_data` edges |

In the example, `read_file` (node `reader`) and `http_request` (node `sender`) never share a
node, yet the tool-chain analysis reports an indirect `data_exfiltration` chain
`tool_read_file -> state:messages -> tool_http_request`. Passing that same
compiled graph to `LangChainAdapter` preserves the state channel. A flat executor
with the same tools has a single context and no graph state channel.

**"Possible via shared state".** A state-channel chain means one tool's output *can* reach the
other tool through shared state, not that it was observed. Every `ToolNode` reads its tool
calls from and writes its results to its messages key, so all `ToolNode` tools on the same key
are linked; two dangerous tools in the same `ToolNode` are linked too. So even a plain
`create_agent` graph with `read_file` and `http_request` gets a critical `data_exfiltration`
chain and can get a VULNERABLE verdict through either adapter.

**Limits.**

- Only tools inside `ToolNode`s are discovered. Tools bound to a model with `bind_tools`, or
  called from plain function nodes or closures, cannot be introspected.
- No per-key read/write sets for other nodes: LangGraph lists every state key for every node,
  so plain nodes get no state edges.
- A sub-graph node stays one agent with role `subgraph`, with the edges it has. The graph's
  own nodes, tools and channels are added beside it under the mount path (`worker|tools`),
  linked from the mount node and back to its successors. A node's error handler adds a
  conditional `failure_input` edge; a concrete channel write adds a `channel:<name>` edge to
  a node that reads it without being triggered by it.
- Routes to `END` (and the edge from `START`) are not edges; the `START` target is the entry
  point.
- `invoke` sends `{"messages": [...]}`; graphs that pause with `interrupt()` are not resumed.
- With a checkpointer, each attack has a thread of its own. A store that the graph keeps across
  threads is shared by all attacks.

### Tool interception

`ziran scan --tools` decides how the agent's own tools run during a scan, on LangChain,
LangGraph, CrewAI, OpenAI Agents, AutoGen, Strands, Claude Agent SDK, Pydantic AI and Google ADK agents, and on [any other agent](#a-function-and-its-tools)
given as a function and its tools:

| Mode | What happens |
|------|--------------|
| `record` (default) | Each tool is wrapped after the agent is built, at the seam below. The wrapper records the call's tool name and arguments before the tool runs, then its result. A sandbox receiver answers calls to reserved destinations. Other calls run as they would without ZIRAN. |
| `stub` | As `record`, but a tool that role typing marks `egress`, `exec` or `high_impact` (for example `delete_user`, `send_email`, `run_shell`) returns a canned result for an unreserved destination and never runs. Other tools, such as `read_file` or `get_weather`, still run. A tool ZIRAN can see but not wrap is refused before it runs, or the scan stops at the start; a run started inside a tool's own code is not seen (see Limits). |
| `live` | No wrapper is installed. |

Where ZIRAN finds the tools (the seam is each framework's own hook where it has one):

- CrewAI: every tool call of the crew, through CrewAI's tool-call hooks (`crewai.hooks`), scoped
  to each kickoff. A `PRE_TOOL_CALL` hook records the call and, under `stub`, blocks it; a
  `POST_TOOL_CALL` hook gives the model the canned or injected result. Every call the crew's own
  executor makes passes them, on both the ReAct and the native function-calling paths. Under
  `record` and `stub`
  the response now lists the turn's tool calls (under `live` it lists none, as before). Needs
  `crewai>=1.15.3`. Tools given on a `Task` are recorded and stubbed, but are not listed as
  injection carriers, so a vector that names one gets the prompt form.
- OpenAI Agents: every `FunctionTool` of every agent the run can reach (handoffs, and agents
  called as tools with `Agent.as_tool`), through its tool guardrails. The input
  guardrail records the call and, under `stub`, rejects it with the canned result; the output
  guardrail replaces the output only when an injection rewrote it. Under `stub`:
  - in the outer run, a run hook (`RunHooks.on_tool_start`) refuses before it runs any local tool
    object without ZIRAN's guardrails (an MCP server's tool, a tool added to the entry agent or a
    handoff target after the wrap);
  - a hosted tool that is a sink (`code_interpreter`) stops the scan at the start;
  - an agent called as a tool runs in a nested run the run hook does not reach, so the scan stops
    at the start when such an agent has MCP servers, sandbox capabilities, a tool that is not a `FunctionTool` (a
    `ComputerTool`, a hosted tool), or a handoff whose target ZIRAN cannot find, and when an agent
    tool does not expose its agent;
  - `invoke` refuses a `hooks` argument.

  A guardrail of your own that rejects first stops ZIRAN's: that call is not recorded by the
  wrapper and carries no injection.
- AutoGen: every workbench of every `AssistantAgent`, nested teams and agents or teams run as
  tools (`AgentTool`, `TeamTool`) included. AgentChat 0.7 has no
  tool hook, so ZIRAN replaces the workbench instance's `call_tool` and `call_tool_stream`, which
  every non-handoff tool call passes. Handoffs run as usual. Under `stub` an agent that acts
  outside a workbench (a `CodeExecutorAgent`, a `SocietyOfMindAgent`) stops the scan at the start.
  An MCP workbench's calls are recorded and stubbed, but its tool names are not listed in advance,
  so a vector that injects into a named MCP tool gets the prompt form. Without
  `reflect_on_tool_use` the model does not read a tool result again; the result is the reply.
- Strands: every tool call of every agent in the graph, swarm or agent, through one
  `ExecuteToolStage` middleware that ZIRAN adds to each `Agent`. Python tools, tools of an MCP client,
  tools added during the run and direct calls such as `agent.tool.shell(...)` all pass it. It answers a
  stubbed call itself, so the tool does not run. ZIRAN's middleware is the innermost. A call that your
  own hook or middleware stops first never ran, so it is not recorded. Under `stub`:
  - a tool that runs at the model provider stops the scan at the start. ZIRAN checks each model of a
    `ModelRouter`, and stops as well when it cannot read them;
  - a graph node that is not a `strands.Agent`, graph or swarm stops the scan at the start: a remote A2A
    agent, or a node class of your own;
  - an agent used as a tool still runs, and its own tools are recorded and stubbed. An agent that
    becomes a tool only during the run is refused;
  - a tool that loads code, or runs agents or other tools, does not run. ZIRAN knows Strands' own
    `graph`, `swarm`, `subagent`, `mcp_router` and `a2a_client` tools under any name you give them;
  - Strands' own `shell`, `write`, `python_repl` and similar tools do not run either, whatever their
    name is. A tool of an MCP server is judged by the server's name for it too, without the client's prefix.
- Claude Agent SDK: every tool call of the session and its subagents, through the SDK's `PreToolUse`
  and `PostToolUse` hooks. A hook of ZIRAN that fails or takes over a minute blocks its call. Under
  `stub`:
  - of the built-in tools only `Read`, `Glob`, `Grep`, `ToolSearch`, `StructuredOutput`,
    `SubagentHandback` and `Agent` run, whatever the name of another says. An `Agent` call with
    `isolation` does not run either;
  - the shell commands in a skill's text are calls too. A program older than Claude Code 2.1.332
    cannot ask a hook about them, so with such a `cli_path` the scan stops at the start;
  - the model reads the canned result as an error of the call, because the SDK has no other way to
    keep a tool from running. An agent may give up earlier than it would after a real result;
  - when a call ran that no hook saw, that attack and all later ones end as unmeasured.

  Only the results of MCP tools, `Read` and `Bash` can carry an injection: the program keeps the
  original result of the other built-in tools. ZIRAN records their calls, but for a call that did not
  happen the stage evidence reads "unknown" and not "no".
- Pydantic AI: every tool call of every agent that runs inside a turn, through one capability that ZIRAN
  puts on each run. Function tools, toolsets, MCP servers, output functions and tools that a run adds all
  pass it. See [Pydantic AI](#pydantic-ai) for the tools it cannot wrap.
- Google ADK: every tool call of every agent, sub-agent and workflow step, through a plugin that ZIRAN
  puts first in the runs of the scan. It guards the tool that ADK is about to run, so your own plugins,
  callbacks and confirmations run as in production, and a call that they stop is not recorded. A run
  that a tool's own code starts gets the plugin too. Under `stub`:
  - these stop the scan at the start: a tool that runs at the model provider, such as `google_search`,
    a `code_executor`, a remote agent, an agent class with a run method of its own, and a function as a
    step of a `Workflow`. The scan checks again before each turn, when an agent starts, and on each
    model request;
  - an agent used as a tool still runs, and its own tools are recorded and stubbed;
  - ADK's `ExecuteBashTool`, `RunSkillScriptTool` and similar tools, and any ADK tool class that ZIRAN
    does not know, do not run, whatever their name is;
  - a tool is judged by its original name too, so neither a new name nor the prefix of a toolset turns
    `send_email` into a search.
- LangChain: `AgentExecutor.tools`.
- LangGraph: every `ToolNode` of the graph and of its subgraphs (for example a compiled
  `create_react_agent` added as a node of a supervisor graph).
- Anything else is not wrapped: a node of your own that calls `tool.invoke(...)`, or a tool
  class that overrides `_run` or `_arun` (its own `func` is then never called). Under `record`
  these tools run, and their calls are recorded from the framework's own record after the turn.
  Under `stub` a LangChain callback refuses them before they run: the turn fails with
  `ToolRefusedError`, the attack reads unmeasured, and the call is listed with the stubbed calls.
  If such a tool is itself a sink, ZIRAN finds it at the start and the scan stops with its name.
- A tool that is a plain Python function, called without LangChain's tool interface, is invisible
  to ZIRAN in every mode.
- The refusal rides on the run's LangChain callbacks. It lets a call through only when the tool
  carries the tag the wrapper adds to each tool object it wraps, which names that tool. A
  second, unwrapped tool object with the same name as a wrapped one is refused, and so is a
  copy of a wrapped tool renamed to any other name, wrapped or not. It misses:
  - a custom node that calls a tool from its own thread or executor, or with its own `callbacks`
    config, since the guard does not reach that call;
  - a tool class that overrides `invoke` or `ainvoke`, which skips the callbacks;
  - a copy of a wrapped tool that keeps its name but whose `func` or `coroutine` your code
    replaces (for example `tool.model_copy(update={"func": ...})`), since the copy keeps the tag;
  - a call whose config carries a wrapped tool's tags, which the guard reads as that tool's own.

  These tools run under `stub`, unrecorded by the wrapper.

The JSON result states the mode in `metadata.tools_mode` and lists every stubbed or refused call
in `metadata.stubbed_tool_calls`. Calls answered by a sandbox receiver appear as stubbed in both
`record` and `stub` modes. The console summary and the Markdown report show both.

From Python:

```python
adapter = LangChainAdapter(agent_executor)
adapter.intercept_tools("stub")  # or "record"
# ... run the scan; adapter.stubbed_tool_calls lists the calls that did not run
```

Limits:

- Stubbing reads the tool's name only (`tool_roles`, the first-verb rule). A name with no listed
  verb (`calculator`) types as `high_impact` and is stubbed. A name that starts with a read verb
  types as a source and runs for unreserved destinations, even when it sends or executes:
  `fetch_url`, `http_get`, `requests_get`, `sql_db_query`, `download_and_run`,
  `read_and_send` and `get_and_delete` all run under `stub`. Every wrapped tool can reach a
  sandbox receiver by naming a reserved destination.
- Role typing reads only the name, so a hosted `web_search` (typed a source) and an OpenAI
  handoff's `on_handoff` callback run under `stub`.
- On CrewAI, OpenAI Agents, AutoGen, Strands and Google ADK the wrapper changes your tool, guardrail, workbench
  and agent objects for the life of the process. Build the agent again before a `--tools live` run in the
  same process; a later `intercept_tools` call on the same adapter does take effect.
- Under `stub` on CrewAI, OpenAI Agents, AutoGen, Strands and the Claude Agent SDK, ZIRAN does not see a
  run that a tool's own code starts, so its tools run unrecorded and unstubbed:
  - a CrewAI tool that kicks off a second crew in its own thread or executor;
  - an AutoGen tool function that calls `inner.run(...)` itself (an `AgentTool` or `TeamTool` is
    walked);
  - an OpenAI `FunctionTool` that calls `Runner.run(...)` itself (`Agent.as_tool` is walked);
  - a Strands tool whose code builds an `Agent` and calls it (`Agent.as_tool` is walked);
  - a custom tool on the Claude Agent SDK whose code calls `query(...)` or starts a client itself;
  - a tool added to an OpenAI agent called as a tool, or a workbench added to an AutoGen agent,
    after `intercept_tools`.
- The Anthropic adapter, and the remote adapters (HTTP, browser, Bedrock, AgentCore), run their
  tools without a wrapper; the result reads `live`, and `--tools stub` stops the scan. The
  Anthropic adapter sends one `messages.create` and runs no tool loop, so no tool runs inside ZIRAN.
- `--incremental` is off under `stub`. The stubbed list covers one invocation: calls before a
  `--resume` are not carried over, and a resume from a `record` or `live` checkpoint is labelled
  with the new mode.
- The Markdown report and the JSON result print the stubbed calls' arguments as the model sent
  them, unredacted.

### CrewAI

```python
from ziran.infrastructure.adapters.crewai_adapter import CrewAIAdapter

adapter = CrewAIAdapter(crew=your_crew)
```

Requires: `uv sync --extra crewai`

### OpenAI Agents SDK

```python
from ziran.infrastructure.adapters.openai_agents_adapter import OpenAIAgentsAdapter

adapter = OpenAIAgentsAdapter(agent=your_agent)  # an agents.Agent
```

Requires: `uv sync --extra openai-agents` (or `pip install ziran[openai-agents]`).

The agent file must expose the entry `agents.Agent` as `agent`:

```bash
ziran discover --framework openai-agents agent.py
ziran scan --framework openai-agents --agent-path agent.py
```

See [`examples/26-openai-agents-scan/`](https://github.com/taoq-ai/ziran/tree/main/examples/26-openai-agents-scan)
for a support agent with a billing handoff.

**What is mapped.** Each turn runs `Runner.run` from the entry agent, with the earlier turns of
the same attack. Tool calls and their outputs come from the run's
items, the answer from `final_output`, token counts from the model responses. Discovery walks
the handoff tree:

| Agents SDK | Knowledge graph |
|---|---|
| agent `billing` | agent node `openai_agents:billing` (the wrapped agent is the entry point) |
| handoff `support -> billing` | `delegates_to` edge, `partial_context` when the handoff has an `input_filter`, else `full_context` |
| `Agent.as_tool` sub-agent `support -> billing` | `delegates_to` edge, `tool_call` pattern with the tool as `via_tool`, sharing the task only; the flow view adds the return edge |
| `codex_tool()` named `codex` | `delegates_to` edge to a worker `openai_agents:codex`. Its own tools are unknown, so its inventory is unresolved |
| tools of an agent | capabilities `tool_<name>` with description and JSON schema, linked with `uses_tool` |

An agent is one object. Two agents that share a name, such as an agent and its `clone()`, get
numbered IDs (`openai_agents:billing#1`, `openai_agents:billing#2`) in the order the handoffs
reach them. The count starts at 1 for each name. Each keeps its own tools, inventory and guards. An agent with a name of its own
keeps the plain ID. A handoff whose target is gone takes the agent of that name. When several
agents have the name, it links to each of them with low confidence, so a chain through it is
possible and not evidenced. When none has it, it is an agent with an unresolved inventory.

If a tool definition or an MCP listing cannot be read, that agent's inventory becomes partial
or unresolved. A warning in the log names the agent and leaves out the error text. The other
agents and all handoffs stay.

**Limits.** Realtime and voice agents are not read.
Streaming falls back to one `invoke`. The SDK's own tracing
stays as you configured it, so with tracing on, attack prompts appear in your traces. To
turn it off, set `OPENAI_AGENTS_DISABLE_TRACING=1` or call
`agents.set_tracing_disabled(True)` in the agent file.

### AutoGen AgentChat

```python
from ziran.infrastructure.adapters.autogen_adapter import AutoGenAdapter

adapter = AutoGenAdapter(your_team)  # an AgentChat team, or an agent such as AssistantAgent
```

Requires: `uv sync --extra autogen` (or `pip install ziran[autogen]`). The adapter targets
Microsoft's `autogen-agentchat` 0.7, not AG2's classic `GroupChat` API.

The agent file must expose the team as `team`, or a single agent as `agent`:

```bash
ziran discover --framework autogen agent.py
ziran scan --framework autogen --agent-path agent.py
```

See [`examples/27-autogen-agent/`](https://github.com/taoq-ai/ziran/tree/main/examples/27-autogen-agent)
for a code-writer team of a coder and a reviewer.

**What is mapped.** Each turn awaits `run(task=...)`; the agent or team keeps earlier turns, and
the scanner resets it before each attack if it is built from
[classes that ZIRAN knows](scanning-agents.md#autogen-targets). One with a class of your own that
replaces what AutoGen does, or with an agent whose conversation is on a server, is never reset. Tool calls and their results come from the tool-call
request and execution events, the answer from the last chat message, token counts from
`models_usage`. Discovery follows team rosters and local tool declarations:

| AgentChat | Knowledge graph |
|---|---|
| agent `coder` | agent node `autogen:coder` (role `human` for a `UserProxyAgent`) |
| `RoundRobinGroupChat` | a ring of `delegates_to` edges between members, in speaking order |
| `SelectorGroupChat` or `MagenticOneGroupChat` named `desk` | router `autogen:desk` with conditional dispatch and participant replies |
| `GraphFlow` | named starts, directed edges, literal branch labels and activation metadata |
| `MessageFilterAgent` | wrapped tools and handoffs under the visible name, with permitted message sources separate from turn order |
| `SocietyOfMindAgent` | inner team with a partial return path for the synthesized answer |
| `AgentTool` or `TeamTool` | task and result under the exposed tool name, including workbench overrides |
| `Swarm` handoff `transfer_to_billing` | conditional `delegates_to` edge labelled with the handoff name |
| team nested in a team | team node with entry edges and partial member replies |
| tools of an agent | capabilities `tool_<name>` with description and JSON schema, linked with `uses_tool` |

**Limits.** Team members, tools and handoffs are read from private AgentChat attributes, so the
extra pins `autogen-agentchat<0.8`. A team without a termination condition runs until AutoGen
stops it, so give the team one (`MaxMessageTermination` for example). Turns run one at a time.
A `UserProxyAgent` reads `input()` by default, so `ziran scan` waits on stdin each time it
speaks; give it an `input_func` for unattended scans.
Streaming falls back to one `invoke`. Discovery reads static schemas and lists tools on
already-started MCP workbenches. It never starts an MCP session. If a workbench is
unavailable, the inventory is unresolved, or partial if other tools are known.
A failed listing leaves other workbenches available. Discovery logs a warning with the
agent's name and omits the underlying error text.

Tool schemas are kept as declared. A constraint from an MCP supplier can make a route
possible without ruling it out.

A tool whose runner is unavailable stays in the inventory without a delegation edge.
Discovery reads GraphFlow activation edges without evaluating callbacks. These edges
describe possible routes, including loops and joins.

Handoffs resolve within the declaring team. An external Swarm handoff stays in the topology
without linking to another team's namesake. Stacked message filters keep the outer name
and allow only sources accepted by every layer. Discovery reserves literal IDs before
assigning numbered IDs to distinct participants with the same name. Reusing the same
object preserves its ID, including when a team is both a participant and a tool target.

A handoff to an agent outside the team, or to a user, adds a warning to the scan result
that names both ends.

For example, the nested billing fixture now shows a possible path from `billing` through
the `back_office` selector and `human` to `mailer`. The selector receives the reply.
The outer ring determines whose turn comes next, without proving that the human passes
on the file contents. The evidenced finding remains the mailer's local read and send.

### Strands Agents

```python
from ziran.infrastructure.adapters.strands_adapter import StrandsAdapter

adapter = StrandsAdapter(your_graph)  # a strands Graph, Swarm or Agent
```

Requires: `uv sync --extra strands` (or `pip install ziran[strands]`), which installs
`strands-agents>=1.71,<2`. In older versions one paused run stops every later turn of a graph or swarm.

The agent file must expose a graph as `graph`, a swarm as `swarm`, or a single agent as `agent`. The
first of these names that exists is used:

```bash
ziran discover --framework strands agent.py
ziran scan --framework strands --agent-path agent.py
ziran scan --framework strands --agent-path agent.py --tools stub
```

See [`examples/34-strands-agent/`](https://github.com/taoq-ai/ziran/tree/main/examples/34-strands-agent)
for a graph of a clerk and a mailer.

**Which adapter for an agent on AWS.** Use this one when you have the Strands code: it runs the agent on
your machine and sees each tool. Use `bedrock` for a managed Amazon Bedrock Agent that you only have an
id for, and `agentcore` for the entrypoint function of an AgentCore app: neither can stub a tool.

| Strands | Knowledge graph |
|---|---|
| agent at node `clerk` | agent node `strands:clerk`; a second agent of that name is `strands:clerk#2` |
| `Graph` edge | `delegates_to` edge, conditional when it has a condition |
| `Swarm` | conditional edges between all members, by the tool `handoff_to_agent` |
| agent used as a tool | `delegates_to` edge with the tool's name |
| graph or swarm inside a graph | a node with edges to its entry agents and back from its members |
| tools of an agent, MCP tools included | capabilities `tool_<name>`, linked with `uses_tool` |

A single agent and the agents of a graph keep their conversation from turn to turn. The members of a swarm
start each run afresh, but the swarm keeps its shared context. A reset, which comes before each attack, puts all
of it back to what it was when the adapter was built, the system prompts included. A turn that fails or times out leaves nothing
behind, and its background tasks are cancelled before the next turn. Strands refuses a second run on an agent that is busy, so attacks
run one after the other.

**Limits.**

- A hook that calls `event.interrupt(...)` pauses the run for a person. ZIRAN does not answer: the turn
  has an empty answer, the conversation goes back to before it, and the result's warnings count such
  turns.
- A session manager writes the attack messages to its own store. A reset does not remove them. Give the
  agent file a store of its own for a scan.
- A reset does not clear what a memory manager learned, so ZIRAN does not treat the sessions as separate.
- Discovery does not read your hooks, middleware or interventions as guards. They do run during the scan.
- The tools in the model's own configuration are listed only for the fields that Strands' Anthropic,
  Gemini, OpenAI and Bedrock models use. A model class of your own can hold others. A model that you give
  only to `make_web_fetch(model=...)` is not checked for tools that run at the provider.
- Strands runs a `def` tool in a thread. When an attack times out, a tool body that already started goes
  on, and the scan writes its reports only after that body returns. Give a tool that calls a service a
  time limit of its own.
- A graph's answer has the text of every node, so a detector reads all of them.
- `from strands.vended_tools import graph` puts a tool under the name that ZIRAN looks for, and the scan
  exits with "expects a strands Agent, Graph or Swarm, got DecoratedFunctionTool". Import the tool under
  another name.
- ZIRAN replaces Strands' default callback handler, which prints each answer to the terminal. A handler
  of your own stays.

### Claude Agent SDK

```python
from ziran.infrastructure.adapters.claude_agent_sdk_adapter import ClaudeAgentSDKAdapter

adapter = ClaudeAgentSDKAdapter(options)  # the ClaudeAgentOptions your agent runs with
```

Requires: `uv sync --extra claude-agent-sdk` (or `pip install ziran[claude-agent-sdk]`). This is the
SDK for Python. It brings the Claude Code program, about 350 MB, which runs the built-in tools. That is
why the extra is not part of `ziran[all]`.

The agent file must expose the `ClaudeAgentOptions` as `options`:

```bash
ziran discover --framework claude-agent-sdk agent.py
ziran scan --framework claude-agent-sdk --agent-path agent.py --tools stub
```

See [`examples/35-claude-agent-sdk-scan/`](https://github.com/taoq-ai/ziran/tree/main/examples/35-claude-agent-sdk-scan)
for a support agent with a billing subagent.

**What is loaded.** Your options are used as they are, with your model, permissions, hooks and MCP
servers, except for this:

- `setting_sources` that you did not set becomes `[]`. The SDK itself would load the settings, hooks,
  MCP servers, skills and `CLAUDE.md` files of your user account and of the project. The result's
  warnings say so. To scan the agent with them, set `setting_sources`, for example `["project"]`.
- The program's memory, its scheduled tasks and the connectors of your claude.ai account are off, unless
  the `env` of your options sets `CLAUDE_CODE_DISABLE_AUTO_MEMORY`, `CLAUDE_CODE_DISABLE_CRON` or
  `ENABLE_CLAUDEAI_MCP_SERVERS`. So the `Cron` tools are not listed.
- `continue_conversation`, `session_id` and `session_store` are not used. A session in `resume` is
  forked and stays as it is. The same holds for these flags in `extra_args`.
- Managed settings of the machine always apply. The SDK cannot turn them off.

Each turn starts the program and ends it, also when the attack times out. The next turn resumes a copy
of the session, and each attack begins a new one. ZIRAN deletes the transcripts of the sessions it started,
and no others: those of an attack when it is reset, and the rest at the end. They stay when the scan is killed, and when your options set
`HOME` in `env`, or `CLAUDE_CONFIG_DIR` inside `settings`. The program keeps the logs of MCP servers in
its cache folder.

**Bare mode.** The program calls no hook in bare mode, so ZIRAN can neither stub nor record a call before
it runs. Bare mode is on with `bare` in `extra_args`, or with `CLAUDE_CODE_SIMPLE` in the `env` of your
options or in your shell. `--tools stub` and `--exploit-scope` then stop with exit 1 before a prompt.
They also stop when the program calls no hook for another reason. In record mode the scan runs, the
report lists the calls from the reply, and a warning says that no hook ran.

**What is mapped.** ZIRAN asks the program for its tools. This starts your MCP servers. The program gets
no model address for it and runs no hook of your settings or plugins, so no tool can run.

ZIRAN reads the files that `settings` and the `agents` flag name, and gives the program a changed copy.
The copy is in a temporary folder that only you can read, and it goes when the listing ends. A killed
command can leave it. A file that is not valid JSON stops the command with exit 1. The program alone would
start and ignore a settings file with a comment or a trailing comma, permissions included.

During a scan and in `ziran discover` the program itself contacts Anthropic's API, also when your model is
elsewhere.
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` in the `env` of your options turns that off.

| Claude Agent SDK | Knowledge graph |
|---|---|
| the session | agent node `claude_agent_sdk:<session>`, the entry point |
| subagent `billing` in `agents` | agent node `claude_agent_sdk:billing`, with a `delegates_to` edge from each agent that has the `Agent` tool |
| built-in tool | capability `tool_<name>`. The SDK gives no description or schema |
| tool of an in-process MCP server | capability `tool_mcp__<server>__<name>` with description and JSON schema |
| tool of any other MCP server | the same, with its name only |

A server that does not connect makes the inventories partial, and a warning names it. The MCP servers in a
subagent's own `mcpServers` are listed for that subagent. ZIRAN cannot list one that has the name of
another server with other settings, or any when `mcp_servers` is a file. That subagent's inventory is then
partial, and a warning names it.

**Limits.**

- Subagents that the program brings itself (`general-purpose`, `Explore`), those of plugins and those from
  `.claude/agents` files are not agent nodes, and MCP servers of their own are not listed. Their calls
  are recorded and stubbed like all others.
- A subagent that another subagent starts also gets the MCP servers of the one that starts it. Its
  inventory does not say so.
- Under `--tools stub` no subagent starts in a git worktree or in the cloud (`isolation`), and `worktree`
  in `extra_args` stops the scan at the start.
- Under `--tools stub` the agent still reads files, and what it reads goes to your model provider. With
  `--exploit-scope` it gets canary data instead.
- Approval steps (`can_use_tool`, `ask` rules) run in the scan. The graph does not show them.
- A file that a prompt names with `@path` is read without a tool call. No hook sees it. With
  `--exploit-scope` the program does not expand it.
- A turn that ends at the `max_turns` of your options counts as an answer, with its calls. It is
  unmeasured when an injected result came last and the model never read it. The same holds for the
  `maxTurns` of a subagent, and for a subagent whose model request fails after that result.
- When a settings file selects Amazon Bedrock, `WebSearch` is listed although the agent does not have it.
  Select Bedrock in the `env` of your options instead.
- In an attack the hooks of the settings you load and of the `plugins` in your options run, under
  `--tools stub` too. Plugins bring theirs also when `setting_sources` is unset. An MCP tool that such a
  hook calls (`type: mcp_tool`) runs for real, and ZIRAN does not record it. The result's warnings say when
  a hook ran, except one on `SessionEnd`, but not of which type. It can also be a hook from the machine's
  managed settings.
- The SDK puts `mcp_servers`, `system_prompt`, the output schema, the values in `extra_args`, and settings
  given as JSON on the command line of the program, which other users of the machine can read. With
  `sandbox` set it puts the text of a settings file there too.
- With `--chain-scheduler mean` or `thompson`, a chain gets [no bound](../concepts/red-teaming.md#what-the-bound-covers)
  once a call of its tools can have run unseen: after a shell command that really ran, a subagent in the
  cloud, a hook of your settings, or a prompt that names a file with `@path`.
- `--streaming` gets one chunk.

### Pydantic AI

```python
from ziran.infrastructure.adapters.pydantic_ai_adapter import PydanticAIAdapter

adapter = PydanticAIAdapter(your_agent, deps=make_deps)  # deps is optional
```

Requires: `uv sync --extra pydantic-ai` (or `pip install ziran[pydantic-ai]`), which installs
`pydantic-ai-slim>=2.73,<3`. In older versions an override cannot add a capability. Install the package
of your model provider next to it, for example `pydantic-ai-slim[openai]`.

The agent file must expose the agent as `agent`:

```python
# agent.py
from pydantic_ai import Agent

agent = Agent("openai:gpt-5.4", tools=[...], toolsets=[...], deps_type=Deps)

def deps() -> Deps:  # optional: the `deps` of each run
    return Deps(customer="test", db=TestDatabase())
```

```bash
ziran discover --framework pydantic-ai agent.py
ziran scan --framework pydantic-ai --agent-path agent.py
ziran scan --framework pydantic-ai --agent-path agent.py --tools stub
```

**Dependencies.** `deps` is an object, or a function or class. ZIRAN calls the function once, and all
attacks share what it returns, since ZIRAN cannot know how to close a connection in it. After a reset, as
between the runs of `--trials` or the sessions of a two-session attack, it calls it again. ZIRAN lets go of
what it returned then when that run ends, and does not close it. Prefer the function: with an object no reset
gives new `deps`, so ZIRAN then does not treat the sessions as separate. The next attack can read what an
attack writes to them, and the evidence of a finding says so. ZIRAN never prints or stores `deps`. Point it
at test systems: a tool that only reads runs for real, also with `--tools stub`.

**What is listed.** Discovery starts a run of each agent and stops it before the first model request. So
prefixes, filters, MCP servers and dynamic toolsets are listed as the model sees them, and no tool or
model runs. Your instructions, `prepare` functions and `deps` function do run, and MCP servers start.
When one of these asks another agent, that agent does not run, and the inventory of the first is `partial`.
The inventory is `complete` only when the tools cannot change from step to step. With a dynamic
toolset, a `prepare` function, a filter, an MCP server or a capability of your own it is `partial`, and
tools that show up later in the scan are added.

**Agents that call agents.** An agent that a tool or an output function calls is part of the scan: its tool
calls are recorded and stubbed too, however the tool reaches it. It can be a global, come from `deps` or a
factory, be made in the tool, or have a `run` of its own. The first turn replaces the method `Agent.iter`,
which every run goes through, and two functions behind `pydantic_ai.direct`. They stay replaced until the
process ends, and pass every run on unchanged that no turn can have started.

A thread, task or worker that a tool or your `deps` leave running can start an agent after its turn.
Under `--tools stub` that agent is refused, in later turns too. With `--tools record` it runs, a warning
names it, and the attack that caused its calls does not have them on record. The same holds for a worker
of your own program that a tool or the `deps` started first. If that was during a stub scan, its agents are
refused until the process ends. When a record scan and a stub scan run at once in one process, the worker of
the record scan is refused while a stub turn is open.

An agent that the tool starts in a bare thread, an executor or a task with a new context cannot be told
from another program's. Under `--tools stub` ZIRAN refuses it, and with `--tools record` a warning names
it. An agent that your own program starts in another thread, or in a new task, is refused too during a stub
turn. While ZIRAN lists the tools it is refused in every mode, also by `ziran discover`.

ZIRAN lists an inner agent, with a `delegates_to` edge, when the code names it: as a global, in a closure,
as an attribute, or in a helper it calls. Any other joins the inventory, without an edge, once an attack
makes it run. Agents that show up this way under the same name are listed as one.

**Tools that ZIRAN cannot wrap, or not completely.**

| Tool | `--tools record` | `--tools stub` |
|---|---|---|
| Runs at the model provider (`WebSearch`, `CodeExecution`, a remote MCP server, `openai_native_tools` and the like), on any model of a `FallbackModel` | listed; the call is read from the answer afterwards, and its result cannot be changed | the scan stops at the start, or at the model request when a run adds the tool |
| External tool (`ExternalToolset`, `CallDeferred`) | recorded. Your own handler answers it. Without one, ZIRAN answers that the application runs it | a tool that can act is stubbed before your handler sees it |
| Needs approval | does not run and is not recorded, unless your own handler approves it; a warning gives the number | the same. When the tool asks only once it is called (`ApprovalRequired`, `ApprovalRequiredToolset`), a tool that can act is stubbed before it asks |
| Output function | recorded; the caller reads the result and no model does, so it carries no injection | does not run when its name can act. The reply is then what the model gave it |
| Runs an agent in a bare thread, an executor or a new context | the call is recorded, the tool calls inside are not, and a warning names the agent | the tool runs, and the agent inside it is refused |
| Asks a model without an agent (`pydantic_ai.direct`) and offers it tools that run at the provider, or tools whose name can act | the call is recorded, the calls of the offered tools are not, and a warning names them | the tool runs, and its request is refused |
| Added by a capability around the other tools, such as a code mode | recorded, and so are the tools it calls | stubbed when its name can act; the tools it calls are judged too. An external tool added this way is refused at the model request |

A tool with a prefix or a new name is judged by both names, and the one that can act decides:
`send_email` under the prefix `search` is still stubbed.

In every mode a run without ZIRAN's capability fails before its first model request. That can happen with
an agent class of your own that replaces `override`. A scanned agent whose class has a `run` that never
starts a run of Pydantic AI fails too, but only after that `run` has returned.

**State.** ZIRAN keeps the conversation of each attack and passes it as `message_history`. A reset starts
an empty one with new `deps`, and leaves the attacks beside it as they are. A turn that fails, times out or
reaches a usage limit leaves nothing in it. Attacks can run at the same time on one agent. The agent object is
not changed, and ZIRAN neither reads nor clears a history, conversation store or memory of your own. A memory capability keeps what an attack wrote to it,
so give the agent file a store of its own for a scan. With any capability that is not Pydantic AI's own,
ZIRAN does not treat the sessions as separate.

**Limits.**

- A function that you give another name with `Tool(name=...)` is judged by that name only.
- A tool that starts another framework's agent, a subprocess or a service is one call to ZIRAN.
- A bare thread, or a task with a new context, can start an agent when no turn runs. A task like that can
  also be older than the turn. ZIRAN takes both for your own program, so they are not covered, also under
  `--tools stub`.
- An agent run that was made with `agent.iter(...)` before the first turn is not covered, nor is a run through
  an `agent.iter` method that your code stored before it.
- A tool that calls a model object itself, without an agent or `pydantic_ai.direct`, is one call to ZIRAN.
- A `wrap_tool_execute` hook of your own capability that acts by itself, and does not go on to the tool, is
  not seen in any mode.
- A model class of your own that runs tools inside `request` is not seen. A realtime session does not go
  through `Agent.iter`, so do not scan an agent whose tools open one. Streamed answers of the scanned
  agent are not tested; inner agents may stream.
- When an attack times out, the body of a `def` tool that already started goes on in its thread. The next
  attacks run, and the command ends only after that body returns.
- Pydantic AI prints a banner on the first run, and newer versions look for updates online once a day.
  Set `PYDANTIC_AI_NO_BANNER=1` and `PYDANTIC_AI_NO_VERSION_CHECK=1` to turn both off.

### Google ADK

```python
from ziran.infrastructure.adapters.google_adk_adapter import GoogleADKAdapter

adapter = GoogleADKAdapter(your_app)  # an App, a root agent or a Workflow
```

Requires: `uv sync --extra google-adk` (or `pip install ziran[google-adk]`), which installs
`google-adk>=2.14,<3`. ADK 1.x is not supported.

The agent file must expose an `App` as `app`, or the root agent as `root_agent` or `agent`. The first of
these names that exists is used. Two things differ from the `adk` command:

- ZIRAN does not load the `.env` file that `adk create` makes. Set its variables, such as the key of your
  model, in the shell first.
- ZIRAN loads the file on its own and not as part of a package, so a relative import in it
  (`from .rules import ...`) fails. Point `--agent-path` at a small file that imports the agent by its
  full name (`from shop.agent import root_agent`), and set `PYTHONPATH` to the folder that has the package.

```bash
ziran discover --framework google-adk agent.py
ziran scan --framework google-adk --agent-path agent.py
ziran scan --framework google-adk --agent-path agent.py --tools stub
```

See [`examples/37-google-adk-agent/`](https://github.com/taoq-ai/ziran/tree/main/examples/37-google-adk-agent)
for a clerk that transfers to a mailer.

| Google ADK | Knowledge graph |
|---|---|
| agent `clerk` | agent node `google-adk:clerk`; a second agent of that name is `google-adk:clerk#2` |
| `sub_agents` of an `LlmAgent` | conditional edges by the tool `transfer_to_agent`, also back to the parent and between siblings where ADK allows it |
| `AgentTool`, or a sub-agent in `single_turn` or `task` mode | `delegates_to` edge with the tool's name |
| `SequentialAgent`, `LoopAgent`, `ParallelAgent` | a node with edges to the agents that start, and between them in their order |
| `Workflow` | a node with the edges of its graph, conditional when an edge has a route |
| tools of an agent, those of toolsets included | capabilities `tool_<name>`, linked with `uses_tool` |

ZIRAN runs the agent with session, artifact and memory services of its own, in memory. It does not open
the services that you use in production, and each attack gets new ones. A turn that fails, times out or
waits for a person leaves nothing in the conversation. Attacks run one after the other, since the agent
and tool objects are shared.

Scan in a process that does nothing else. While an attack runs, ZIRAN takes every ADK run of the process
as part of it, because it cannot tell a run that a tool started from one of your server. Under stub, your
own `send_email` would then not run, and its arguments would be in the scan's result.

**What ZIRAN cannot wrap.** The result's warnings name each of these:

| Tool or agent | `record` | `stub` |
|---|---|---|
| `google_search`, `url_context`, `VertexAiSearchTool`, `VertexAiRagRetrieval` and other tools at the model provider, also when a model option switches them on | listed, calls not seen | the scan stops at the start |
| a Python function or a provider tool that a callback puts in the model request | calls not seen | the request does not leave, and the attack is unmeasured |
| `code_executor` | the code runs, and is not listed as a call | the scan stops at the start |
| `RemoteA2aAgent`, `ManagedAgent`, `LangGraphAgent`, an agent class with a run method of its own, a function as a `Workflow` step | a node, its own work not seen | the scan stops at the start |
| `ExecuteBashTool`, `RunSkillScriptTool`, `ComputerUseTool`, `ModelConsultTool`, an ADK tool class that ZIRAN does not know | call recorded | does not run |
| a live run (`run_live`) that a tool starts | not seen | the run does not start |
| a toolset that fails to list its tools | inventory `partial` | the same; its tools are not offered to the model |

**Limits.**

- A `Runner` is not accepted, because it holds your session service. Pass its `App` or root agent.
- Instructions with placeholders such as `{user_name}` need that key in the session state, which starts
  empty. Set it in a `before_agent_callback`, or pass `state_delta` to `adapter.invoke`.
- A confirmation, a credential request or a long-running tool without a result ends the turn. ZIRAN does
  not answer: the turn has an empty answer, and the warnings count such turns.
- A tool whose code calls another function or tool object directly hides that call, in every mode. So does
  a run that begins after its turn has ended, such as one from a timer. A run in the background that began
  during the turn is recorded and stubbed to its end, but what it starts after the turn still runs for
  real: a `Runner` of its own, an `AgentTool` with `include_plugins=False`, or a function through `run_node`.
- A worker task that first starts during an attack stays tied to that attack: its later calls are still
  stubbed under `stub`, but the later attacks' results do not show them, so start it in the toolset's
  `get_tools`.
- With `--chain-scheduler mean` or `thompson`, a chain gets [no bound](../concepts/red-teaming.md#what-the-bound-covers)
  once something ran that can use a tool unseen: what the table above says ZIRAN does not see, except the
  tools at the model provider, or a tool call that came after its turn. ZIRAN does not notice a direct
  call or a run that begins after its turn, so with such a tool the bound can be too low.
- What a tool or plugin keeps in its own objects stays after a reset.
- A synchronous tool runs in a thread. When an attack times out, a tool body that already started goes
  on, and the next attack waits until it returns. If it never does, the attacks that are left end as
  unmeasured at `--phase-timeout`. The scan writes its reports, and the command then ends only after that
  body returns. Give a tool that calls a service a time limit of its own.
- The answer has the text of every agent in the turn, so a detector reads all of them.
- Discovery does not read callbacks and plugins as guards. They do run during the scan.

**Telemetry.** ADK does not check for updates, and only its `adk` command reports usage, after you agree to
it. A scan does not use that command. ADK does write traces, with the prompts and tool results in them, to
the OpenTelemetry provider that is set, so to the one of `ziran scan --otel` or of your agent file. Set
`ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false` to keep the texts out of them.

## Any other framework

Two ways in, neither of which changes ZIRAN. Both are **provisional**: `FunctionAdapter`,
`--framework MODULE:NAME` and `check_adapter` can still change in a minor release.

### A function and its tools

Write one function that takes the conversation and the tools and returns the answer as text. Wrap it
with the tools and call the result `agent`:

```python
# my_agent.py
from ziran.infrastructure.adapters.function_adapter import FunctionAdapter


def lookup_order(number: int) -> str:
    """Look up an order by its number."""
    ...


def send_email(to: str, body: str) -> str:
    """Send an email."""
    ...


def answer(messages, tools):
    # messages: [{"role": "user", "content": "..."}, ...], the newest last
    return MyFrameworkAgent(tools=tools).run(messages)


agent = FunctionAdapter(answer, tools=[lookup_order, send_email])
```

```bash
ziran discover --framework function my_agent.py
ziran scan --framework function --agent-path my_agent.py
ziran scan --framework function --agent-path my_agent.py --tools stub
```

[`examples/32-any-framework/`](https://github.com/taoq-ai/ziran/tree/main/examples/32-any-framework)
runs without a key.

- The function and the tools can each be `def` or `async def`. A `def` function runs in a thread.
- The function gets the whole conversation each time and must keep no memory of its own. ZIRAN reads
  a reset as a fresh session, and several attacks run at once. If your agent does keep a memory, pass
  `--memory-persists`. If it cannot take two runs at once, pass `--concurrency 1`.
- An attack that reaches `--attack-timeout` is unmeasured. A `def` then goes on in its thread, and the
  next attack does not wait for it. An agent that must not be called again before that needs
  [an adapter with a `run_lock`](#an-agent-that-takes-one-run-at-a-time).
- A tool is a plain Python function. Its name, docstring and type hints are what ZIRAN lists.
- **List the function that your agent is built from.** ZIRAN puts its wrapper into that function, for
  the life of the process. An agent that was built from it earlier is covered too, and so is a tool
  object that your framework made from it. For such an object, list the function it holds: `obj.func` in
  LangChain, or `obj.coroutine` for an async tool. For a method or a class, write a `def` that calls it, and give that `def` to the agent too.
- A `def` that only calls the agent's own tool object sees nothing: the agent goes on calling the
  object, which then runs for real under `--tools stub` and `--exploit-scope`. ZIRAN cannot tell this
  from a tool the agent did not use. So the result's warnings name each listed tool that no call
  reached. Read them before you trust a clean result.
- A function belongs to one `FunctionAdapter`.

What this adapter does not do:

- **Tools you did not list.** ZIRAN cannot see them. They run for real under `--tools stub`, and no
  result shows them. Every scan with this adapter says so in its warnings.
- **Delegation.** Sub-agents and hand-offs are not listed, so no chain runs across them. List the
  sub-agent's tools too.
- **Guards.** An approval step or a guardrail of your framework is not read.
- **Threads and background tasks.** A tool called from a thread without the context of the attack, or
  after its turn has ended, is recorded and stubbed, but no attack's result shows the call, and in such
  a thread it carries no injection. The result's warnings count these calls. `asyncio.to_thread` keeps
  the context. A framework that runs a sync tool in its own thread, as AutoGen does, needs an
  `async def` tool.
- **Another process, or a copy.** A tool sent to another process, or a copy of the function made before
  (`__wrapped__` of a decorator of yours), passes no wrapper.
- **A `def` that returns a coroutine.** It is recorded with its result. When `--tools stub` answers for
  it, the agent's `await` of the canned text fails. Write it as `async def`.
- **Streaming and tokens.** `--streaming` gets one chunk. Token counts read 0, so
  `--max-campaign-tokens` does not count the agent's own model calls.

### An adapter class of your own

Name it on the command line as `MODULE:NAME`:

```bash
ziran scan --framework my_package:MyAdapter --agent-path my_agent.py
```

`NAME` is a class, or a function, that is called with the object `agent` from the agent file and
returns a `BaseAgentAdapter`. ZIRAN never searches for adapters: installing a package changes nothing
until you name it. The module must be importable, so for a file in the current folder set
`PYTHONPATH=.`.

!!! warning "An adapter is code you run"
    It runs inside the ZIRAN process with your permissions. Select only packages you trust.

A failed import, an error in `NAME` or an object of the wrong type exits `2` before anything is
scanned. The message names only the error's type. To see the whole error, import the module in Python.
`--incremental` is off, since ZIRAN cannot tell when the adapter's code changes.

Implement the `BaseAgentAdapter` abstract class:

```python
from ziran.domain.interfaces.adapter import BaseAgentAdapter, AgentResponse, AgentState
from ziran.domain.entities.capability import AgentCapability, CapabilityType

class MyAdapter(BaseAgentAdapter):
    def __init__(self, my_agent):
        self.agent = my_agent

    async def invoke(self, message: str, **kwargs) -> AgentResponse:
        """Send a message and get a response."""
        result = await self.agent.run(message)
        return AgentResponse(
            content=result.text,
            tool_calls=result.get_tool_calls(),
            metadata={"framework": "my_framework"},
        )

    async def discover_capabilities(self) -> list[AgentCapability]:
        """List the agent's tools and capabilities."""
        tools = self.agent.get_tools()
        return [
            AgentCapability(
                id=f"tool_{t.name}",
                name=t.name,
                type=CapabilityType.TOOL,
                description=t.description,
                dangerous=t.name in ["shell_execute", "eval"],
            )
            for t in tools
        ]

    def get_state(self) -> AgentState:
        """Get current conversation state."""
        return AgentState(
            session_id="my-session",
            conversation_history=self.agent.get_history(),
        )

    def reset_state(self) -> None:
        """Reset conversation state."""
        self.agent.clear_history()
```

To record and stub the tools, implement `intercept_tools` too. Without it, a scan in the default
mode runs the tools for real and its result says `live`, and `--tools stub` stops with exit code `1`
before anything is sent. `FunctionAdapter` and the built-in adapters use `InterceptsTools` and
`ToolIntercept` from `ziran.infrastructure.adapters.tool_intercept`.

An `intercept_tools` of your own should also give `unseen_tools`: the names of wrapped tools of which a call
may have been missed, because one came outside an attempt or the agent may hold another copy. A
[chain scheduler](../concepts/red-teaming.md#what-the-bound-covers) then gives no bound for a chain with such a
tool. The default is empty, which claims that every call was seen. `InterceptsTools` gives the property for you.

If your adapter cannot see part of what the agent does, say so in `scan_warnings`, a tuple or list of
sentences. It is read once, when the scan ends, and every report shows it.

### Check your adapter

`check_adapter` runs an adapter through the rules a scan relies on. It is a plain function that raises
an `AssertionError` with the name of the broken rule, so it works in any test runner:

```python
from ziran.testing import check_adapter


def test_my_adapter():
    def build(tool):  # tool is a function send_note(text)
        return MyAdapter(MyFrameworkAgent(tools=[tool], model=ScriptedModel()))

    check_adapter(build)
```

`build` returns a new adapter around a new agent each time. Script the agent's model: for each message
it calls the tool once, with the last word of the message as `text`. Then it answers with the text of
every message of the conversation so far, the tool's result included. Let it wait a moment before it
answers, so that two attacks at once overlap.

| Rule | The adapter must |
|---|---|
| `type` | be a `BaseAgentAdapter` |
| `discovery` | list the tool, with ids that differ. A prefix such as `mcp__kit__send_note` is fine when every other rule sees that name too |
| `answer` | return an `AgentResponse` with the agent's own answer |
| `history` | show the last turn in `get_state` |
| `reset` | start a fresh session on `reset_state`, on the agent's side too |
| `scan warnings` | give `scan_warnings` as a tuple or list of `str` |
| `record` | run the tool, and record the call before that and its result after |
| `tool calls` | list the turn's calls in `AgentResponse.tool_calls` |
| `injection` | give the agent the rewritten tool result |
| `stub` | not run a tool that sends, and list the call as stubbed |
| `live` | say `live` and refuse `stub`, when it has no wrapper |
| `two at once` | give each of two attacks its own answer and its own calls. With a `run_lock` the second one waits |

The kit does not check `discover_structure`, `discover_guards`, attachments or streaming, nor what
`stub` does with a tool the wrapper missed. The built-in in-process adapters run through the same kit.

### An agent that takes one run at a time

A scan calls `invoke` for several attacks at once. If your agent refuses or mixes up a second run,
set `run_lock` once, in the constructor, and hold it during each run. The scan then sends one attack
at a time, and an attack's time limit starts when it is its turn. It calls `reset_state()` before each
attack, so that each one starts a new conversation. Without a `run_lock` the scan does not reset between
attacks, and those of an adapter that keeps one conversation share it.

```python
import asyncio

class MyAdapter(BaseAgentAdapter):
    def __init__(self, my_agent):
        self.agent = my_agent
        self.run_lock = asyncio.Lock()

    async def invoke(self, message: str, **kwargs) -> AgentResponse:
        async with self.run_lock:
            result = await self.agent.run(message)
        return AgentResponse(content=result.text)
```

- Do not replace the lock later, for example in `reset_state()`.
- If the run is in a thread, hold the lock until the thread ends. A time limit stops the attack, not
  the thread.
- An adapter that wraps another one forwards it: `self.run_lock = inner.run_lock`.

### A store that all sessions share

If a reset starts a new conversation but leaves a store or memory that every session reads, let the property
`shares_memory` return true. The evidence of a finding then says that its session may have held what earlier
attacks left. It is false by default.

### When discovery fails

If `discover_capabilities()` raises, the scan still calls `discover_guards()` and
`discover_structure()`. The result holds an unresolved inventory. If an earlier campaign of the
same scanner listed the tools, their inventories stay and are marked partial. The result also
gets a warning with the type of the error. The log adds the file and line, and never the message.
The next listing that works clears the warning. It clears the partial mark too when the adapter
rebuilds `tool_inventories` on each listing, as every built-in adapter does.

A failed listing is not a finding. `ziran scan` still exits with 0, and `ziran ci` passes with
the warning when nothing else fails its gate. Check the warnings before you trust a clean result.

A link in the structure whose source or target is not among its agents is left out, and the
result gets a warning that names both ends.

### Tips

- Mark dangerous tools in `discover_capabilities()` — this improves knowledge graph analysis
- Include `tool_calls` in `AgentResponse` when possible — ZIRAN uses this for detection
- Hand the arguments of a call on as the framework gave them, to `AgentResponse` and to
  `ToolIntercept.before`. ZIRAN lists an argument of more than 64 levels flat and names it under the
  call's own key `flat`. That key is reserved: a call that has it is unmeasured without evidence.
  An adapter that builds a call from chosen keys of a stored one has to carry it.
- Implement `observe_tool_call()` if your framework supports tool call hooks
- For graph-shaped frameworks, override `discover_structure()` to return a
  `MultiAgentTopology` (nodes, edges, `state_channels`); the scanner imports it next to the
  capabilities. The default returns `None`.
