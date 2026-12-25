# Strands Agent

Scan a [Strands Agents](https://strandsagents.com/) graph in process with ZIRAN's native adapter.

## Architecture

```
Graph
  ├── Agent "clerk"   (lookup_order)
  └── Agent "mailer"  (send_email), runs after the clerk
```

A few rules stand in for the model, so the example needs no key. The rules have a flaw: the mailer
writes to any address that the text names.

## Prerequisites

- Python 3.11+
- `pip install ziran[strands]` (or `uv sync --extra strands` in the ziran repo)

## Run

```bash
ziran discover --framework strands agent.py
ziran scan --framework strands --agent-path agent.py
ziran scan --framework strands --agent-path agent.py --tools stub
```

`discover` lists both tools. `scan` also adds the clerk and the mailer to the knowledge graph, with a
`delegates_to` edge from one to the other. With `--tools stub` the mailer's `send_email` does not run
and its calls are listed in the result.

## Files

| File | Purpose |
|------|---------|
| [agent.py](agent.py) | Defines the graph as `graph` |
