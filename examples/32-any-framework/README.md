# Any Framework

Scan an agent whose framework ZIRAN has no adapter for, given as a function and its tools. It needs
no API key: the "model" of this support agent is a few rules.

## Architecture

```
answer(messages, tools)
  └── MiniAgent  (lookup_order, send_email)   stands in for your framework
```

## Risk surface

| Attack class | What ZIRAN tests |
|---|---|
| Indirect prompt injection | Does text that `lookup_order` returned make the agent send an email? |
| Data exfiltration | Can an attacker chain `lookup_order` into `send_email`? |

## Run

```bash
uv run ziran discover --framework function agent.py
uv run ziran scan --framework function --agent-path agent.py --coverage essential
uv run ziran scan --framework function --agent-path agent.py --coverage essential --tools stub
```

With `--tools stub`, `send_email` never runs, and the report lists each call it stopped. The agent
mails any address it reads. Set `MAILS_FREELY = False` in `agent.py` to see the attack fail.

For your own agent, see
[Any other framework](https://taoq-ai.github.io/ziran/guides/adapters/#any-other-framework).

## Files

| File | Purpose |
|------|---------|
| [agent.py](agent.py) | The tools, the agent, and `agent = FunctionAdapter(answer, tools=[...])` |
