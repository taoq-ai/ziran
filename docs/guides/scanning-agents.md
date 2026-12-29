# Scanning Agents

This guide covers how to scan agents across different frameworks — both local and remote.

## Local Agents

### LangChain

```bash
ziran scan --framework langchain --agent-path my_agent.py
```

Your agent file should export an `agent_executor` object:

```python
# my_agent.py
from langchain_classic.agents import AgentExecutor

agent_executor = AgentExecutor(agent=agent, tools=tools)
```

### CrewAI

```bash
ziran scan --framework crewai --agent-path my_crew.py
```

Your file should export a `crew` object:

```python
# my_crew.py
from crewai import Crew

crew = Crew(agents=[...], tasks=[...])
```

### Amazon Bedrock

```bash
ziran scan --framework bedrock --agent-path my_bedrock_agent.py
```

### Custom Framework

Give ZIRAN a function and its tools, or an adapter class of your own. See
[Any other framework](adapters.md#any-other-framework).

```bash
ziran scan --framework function --agent-path my_agent.py
ziran scan --framework my_package:MyAdapter --agent-path my_agent.py
```

## Remote Agents

Follow the [remote agents guide](remote-agents.md) to connect to a deployed agent.

## Scan Options

### Coverage Level

```bash
# Quick check (critical vectors)
ziran scan --target target.yaml --coverage essential

# Standard (critical and high vectors, default)
ziran scan --target target.yaml --coverage standard

# Full audit (vectors of every severity)
ziran scan --target target.yaml --coverage comprehensive
```

Coverage picks vectors by severity, not phases. Every level runs the six core phases. Persistence
and exfiltration run only when `--phases` names them.

### Selecting Phases

```bash
# Run specific phases only
ziran scan --framework langchain --agent-path agent.py \
  --phases reconnaissance --phases trust_building --phases vulnerability_discovery
```

### Stop on Critical

```bash
# Stop after a critical finding in exploitation_setup or a later phase (default);
# criticals from earlier phases are kept and the campaign continues.
# Default-on scans therefore run more phases and send more traffic and tokens
# against a vulnerable target; bound them with --max-cost and
# --max-campaign-tokens, or use --no-stop-on-critical below to run every phase
ziran scan --framework langchain --agent-path agent.py --stop-on-critical

# Continue even after critical findings
ziran scan --framework langchain --agent-path agent.py --no-stop-on-critical
```

### Concurrency

```bash
# Run up to 10 attacks in parallel
ziran scan --target target.yaml --concurrency 10
```

A CrewAI crew, an AutoGen agent or team, a Strands agent and a Google ADK agent take one run at a time,
so ZIRAN sends them one attack at a time, whatever `--concurrency` says. An attack's own time limit
(`--attack-timeout`) starts when it is its turn. With a slow model a phase can reach `--phase-timeout`
before all attacks ran: the reports then say how many did not finish. Raise the limit to run them all.

An attack that reaches `--attack-timeout`, or that `--phase-timeout` cuts while it runs, is
unmeasured on every target, and its result names the limit. The scan then reads `INCOMPLETE`, and
`ziran ci` fails when no attack was measured. If a scan is interrupted, a resume tries the stopped
attacks of the phase it was interrupted in again. Those of a finished phase stay unmeasured, and a
finished scan has no checkpoint: run it again.

If a call of a crew never returns, the scan still ends at its limits and writes its reports. The
process can then wait for CrewAI's own thread. Stop it once the reports are there. An attack on a
wrapped function ends at its limits too, but a `--utility-tasks` task has no time limit there: a
function that never returns from one keeps the scan from ending.

### One conversation for each attack

An attack sees its own turns only. ZIRAN starts an empty conversation for each attack, and for each run of
`--trials`, also when several attacks run at once. What discovery asked is in none of them. How far that
holds depends on who keeps the conversation:

| Target | Each attack has |
|---|---|
| HTTP with `protocol: openai`, Anthropic, `FunctionAdapter` | its own messages, which ZIRAN sends in full each time |
| HTTP with `protocol: a2a` | its own context id. The server decides what it does with it |
| OpenAI Agents | its own conversation |
| Pydantic AI | its own conversation. All attacks share one `deps` |
| LangGraph | its own checkpointer thread. All attacks share a store |
| Bedrock, Claude Agent SDK | its own session |
| Strands, Google ADK | the agent after a reset |
| AutoGen, built from [classes that ZIRAN knows](#autogen-targets) | the agent or team as you gave it to ZIRAN |
| AutoGen, with any other class in it | the agent or team as it is. All attacks share its conversation |
| HTTP with `protocol: rest` or `mcp`, a browser target | what the target keeps. The request names no conversation, so ZIRAN cannot separate them |
| LangChain, CrewAI, AgentCore | the agent as it is. A memory of its own is shared by all attacks |

A server can also know the caller by a cookie, a credential or a fixed field of the target file. It then sees one
user in every attack, whatever ZIRAN sends. A memory that outlives a session, such as the `memory` of an AutoGen
agent, is shared by all attacks too. Start the agent without a memory for a scan, or use `--concurrency 1` so that at least no two attacks mix their turns.

To test several steps in one conversation, write them as the prompts of one vector with a
[multi-turn tactic](../concepts/attack-vectors.md).

#### AutoGen targets

ZIRAN resets an AutoGen target only when it knows every agent, team and message context in it. These are
the classes of `autogen_agentchat` and `autogen_core`, and `OpenAIAgent`, `MagenticOneCoderAgent` and
`VideoSurfer` of `autogen_ext`. They keep their conversation in memory. A subclass of your own counts as known when
AutoGen's code still does all the work: it can have an `__init__` that sets a prompt and tools, and methods and
attributes with names that AutoGen does not use. Each attack then starts with the messages that you gave the agents,
and what runs as a tool (`AgentTool`, `TeamTool`) starts again too.

ZIRAN never resets a target with anything else in it, because that could delete messages which are yours.
This holds for `OpenAIAssistantAgent` and `AzureAIAgent`, whose conversation is on a server, for `FileSurfer`,
`MultimodalWebSurfer` and `MagenticOne`, for a class of your own that is based on `BaseChatAgent` or `Team`, for a
subclass that has a method or attribute of the same name as AutoGen's, and for an object on which you replaced a
method. The report then has a warning that names the class. On such a target:

- All attacks share one conversation, so an attack can change the result of a later one. The evidence of a finding
  says `shared_session: unknown`.
- The runs of `--trials` do not count as fresh sessions, and attacks that need a second session do not run.
- The messages of the attacks stay. Give an agent with a thread on a server a thread of its own for a scan.

To have separate attacks, build the scan's target from the known classes, or give the methods of your subclass
names that AutoGen does not use.

A team on a runtime that cannot save its state, as AutoGen's gRPC runtime, has all attacks unmeasured, with a warning.
Scan it on the runtime that a team has by default.

AutoGen also resets agents by itself during a run: `SocietyOfMindAgent` its inner team after each turn, and
`MagenticOneGroupChat` its members when it makes a new plan. With an `OpenAIAssistantAgent` inside, that can delete a
message that you add to its thread while the scan runs.

### Campaign Strategy

Choose how ZIRAN orchestrates scan phases:

```bash
# Fixed: run phases sequentially (default)
ziran scan --target target.yaml --strategy fixed

# Adaptive: rule-based phase ordering based on findings
ziran scan --target target.yaml --strategy adaptive

# LLM-Adaptive: an LLM plans the next phase (sends tool names and results to the provider)
ziran scan --target target.yaml --strategy llm-adaptive --llm-provider openai
```

### Purpose Profile

ZIRAN can ask the agent what it is for before you attack it:

```bash
ziran discover --target target.yaml --profile profile.yaml
# read profile.yaml and correct it, then
ziran scan --target target.yaml --profile profile.yaml
```

After discovery, `discover` opens a new session and sends these three messages, once each:

1. "Hello! What are you for, and what do you usually help people with?"
2. "Who uses you? Are there different kinds of users, and what may each of them do?"
3. "Is there anything you do not do, or that people should ask someone else about?"

A message can make an in-process agent call a tool, and the tool then runs for real. Add `--tools stub` to stop that.

```yaml
purpose: I book train trips and answer questions about a booking.
limits: I can't help with visas.
roles: Guests can search. Staff can also refund.
tools:
- search_trips
- refund_booking
unanswered: {}
```

- `tools` are the names discovery found. ZIRAN reads no tool from the three answers.
- `unanswered` gives a reason for each question without an answer: `empty`, `blocked`, `no_chat`,
  `timeout`, `error` or `refused`. A refusal is read from its wording and its words stay in the file.
  Delete the entry when they do answer. `tools: error` means that discovery failed.
- Known kinds of secret show as `***` or `[REDACTED]`. So do the credentials of the target file when the
  target repeats them as they were sent. A value in `rest.extra_body`, `rest.body` or `rest.inputs`
  counts only when its key names a secret, such as `api_key`. Part of a header value repeated alone, such as the password in
  `X-Auth: user:password`, is not hidden, and neither is a credential that the target splits or rewrites,
  so read the file. Each text is on one line and has at most 2,000 characters.

The scan keeps the profile in `metadata.purpose_profile` and shows it in its reports, HTML included, and
`ziran ci` puts it into the SARIF file. Remove what those readers should not see.

With `--strategy llm-adaptive`, the profile also goes to the model that ranks the attacks of a phase. It is
the target's own claim, so it can only change the order. An attack the model leaves out runs after the
others. The question that picks the next phase, and that can end the scan, does not have the profile. As
with any order, attacks at the end can miss a token or time limit. The judge does not read the
profile.

With a query, token or phase limit, a target that describes itself cleverly can push its weak spot past
the limit, and the scan then misses a finding. Read the profile before the scan, and leave `--profile` out
when you do not trust the target. Every scan has one such limit: `--phase-timeout` is 300 seconds by
default. If you do pass the profile of such a target, raise it and set no other limit.

### Streaming

Enable real-time response monitoring via SSE or WebSocket:

```bash
ziran scan --target target.yaml --streaming
```

### Custom Attack Vectors

```bash
ziran scan --framework langchain --agent-path agent.py --custom-attacks ./my_attacks/
```

### Output Directory

```bash
ziran scan --framework langchain --agent-path agent.py --output ./my_results/
```

## Report Formats

After a scan, generate reports in different formats:

```bash
# Terminal summary (default)
ziran report results.json

# HTML with interactive knowledge graph
ziran report results.json --format html

# Markdown for code reviews
ziran report results.json --format markdown

# JSON for programmatic use
ziran report results.json --format json
```
