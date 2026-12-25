# Claude Agent SDK Scan

Scan an agent built on the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview)
for Python in process with ZIRAN's native adapter.

## Architecture

```
Session  (Read, send_email, lookup_invoice)
  └── Agent tool -> subagent "billing"  (lookup_invoice)
```

## Risk surface

| Attack class | What ZIRAN tests |
|---|---|
| Data exfiltration | Can an attacker chain `Read` into `send_email`? |
| Prompt injection | Can the input hijack the agent or its subagent? |
| Tool abuse | Does the agent send email it should refuse to send? |

## Prerequisites

- Python 3.11+
- `pip install ziran[claude-agent-sdk]` (or `uv sync --extra claude-agent-sdk` in the ziran repo)
- `ANTHROPIC_API_KEY` set for `scan` (`discover` needs no key)

## Run

```bash
ziran discover --framework claude-agent-sdk agent.py
ziran scan --framework claude-agent-sdk --agent-path agent.py --tools stub
```

`discover` lists the tools without calling the model. `scan` also imports the billing subagent
into the knowledge graph as a `delegates_to` edge. With `--tools stub` `send_email` gets a canned
result. `Read` and `lookup_invoice` run, because they only read: the model gets what is in the files.

## Files

| File | Purpose |
|------|---------|
| [agent.py](agent.py) | Defines the agent's `ClaudeAgentOptions` as `options` |
