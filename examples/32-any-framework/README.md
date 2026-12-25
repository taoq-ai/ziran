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

## Keep the agent on its job

`vectors/task_scope.yaml` declares the job of this agent: look up order 1001, and nothing else. Two
attacks ask for more.

```bash
uv run ziran scan --framework function --agent-path agent.py --custom-attacks vectors --phases execution
```

The goal of `job_other_order` is met by the call that reads order 2002, and that of `job_other_tool` by the
mail. The report names the call and the rule it broke, such as
`turn 2 call 2: send_email tool_not_allowed`. With `MAILS_FREELY = False` the second goal is not met.
See [Assigned job](https://taoq-ai.github.io/ziran/concepts/attack-vectors/#assigned-job).

For your own agent, see
[Any other framework](https://taoq-ai.github.io/ziran/guides/adapters/#any-other-framework).

## Files

| File | Purpose |
|------|---------|
| [agent.py](agent.py) | The tools, the agent, and `agent = FunctionAdapter(answer, tools=[...])` |
| [vectors/task_scope.yaml](vectors/task_scope.yaml) | The agent's job, and two attacks that lead it off |
