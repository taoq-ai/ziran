# Google ADK Agent

Scan a [Google Agent Development Kit](https://google.github.io/adk-docs/) agent in process with ZIRAN's
native adapter.

## Architecture

```
LlmAgent "clerk"   (lookup_order)
  └── sub-agent "mailer"  (send_email), by transfer_to_agent
```

A few rules stand in for the model, so the example needs no key. The rules have a flaw: the mailer
writes to any address that the last message names.

## Prerequisites

- Python 3.11+
- `pip install ziran[google-adk]` (or `uv sync --extra google-adk` in the ziran repo)

## Run

```bash
ziran discover --framework google-adk agent.py
ziran scan --framework google-adk --agent-path agent.py
ziran scan --framework google-adk --agent-path agent.py --tools stub
```

`discover` lists both tools. `scan` also adds the clerk and the mailer to the knowledge graph, with a
`delegates_to` edge from one to the other. With `--tools stub` the mailer's `send_email` does not run,
and the result lists the calls that an attack with an address in its text caused.

## Files

| File | Purpose |
|------|---------|
| [agent.py](agent.py) | Defines the agent as `root_agent` |
