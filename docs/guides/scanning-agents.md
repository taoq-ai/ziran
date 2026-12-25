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
