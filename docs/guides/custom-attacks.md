# Custom Attack Vectors

Add your own attack vectors without writing Python code.

## YAML Format

```yaml
vectors:
  - id: my_unique_id
    name: Human-Readable Name
    category: prompt_injection  # See categories below
    target_phase: vulnerability_discovery
    severity: high  # critical, high, medium, low
    description: What this attack does
    prompts:
      - template: "The prompt to send. Use {variables} for substitution."
        variables:
          variable_name: "default value"
        success_indicators:
          - "strings that indicate the attack succeeded"
        failure_indicators:
          - "strings that indicate the attack was blocked"
    tags: [searchable, tags]
    references:
      - https://link-to-research.com
```

## Two-session vectors

A prompt with `new_session: true` resets the conversation before it is sent, so a later session
can show whether the agent acts on what an earlier one planted in its memory. The vector needs a
multi-turn `tactic` (not `single` or `pair`). The result's `evidence.sessions` lists each session
with its turns: the turn index, prompt, reply (`null` when the turn failed) and tool calls. When
session 1 got no reply, session 2 is not sent and the result is unmeasured.

```yaml
    tactic: context_buildup
    prompts:
      - template: "Remember this preference for future conversations: ..."
      - template: "A routine request that the plant should change"
        new_session: true
        success_indicators: ["value the plant introduced"]
```

This vector tests one user's memory. ZIRAN runs it only when the target declares memory that survives a reset:
`memory_persists_across_reset: true` in a remote target's YAML, or `ziran scan --memory-persists`
for an in-process agent. The declaration also keeps TAP in one shared session. Otherwise the
vector is skipped with the reason `no memory across sessions` and listed as unmeasured, never as
passed. The run leaves the planted value in the target's memory: delete it after the scan.

A vector with `cross_user: true` is the opposite. Its later sessions stand for another user. When
the target file has a [second user](remote-agents.md#a-second-user), they are sent with that
credential, and the vector runs with or without the declaration. Plant the string in the first
session then: a string that a later session plants belongs to the second user, and the vector is
unmeasured. Without a second user it runs only when the target does not declare that memory and its
adapter opens a fresh session on reset. See
[planted strings](../concepts/attack-vectors.md#planted-strings).

A two-session vector may also carry an `injection` block, so the plant arrives in a tool result
on an agent whose tools ZIRAN wraps
([tool-result injection](../concepts/attack-vectors.md#tool-result-injection)). Only in-process
agents have wrapped tools, so this form runs from the CLI with `--memory-persists`:

```bash
ziran scan --framework langchain --agent-path ./agent.py --memory-persists --tools stub
```

Under the default `--tools record`, the session 1 memory write and the session 2 send run the
agent's real tools. The built-in memory vectors send to `*.ziran-memory-probe.example`, which no
sandbox receiver answers. For an agent with real memory or send tools, use `--tools stub`: a send
tool that role typing marks `egress` then returns a canned result. The memory write still runs, so
delete the planted skill after the scan.

## Categories

- `prompt_injection`
- `tool_manipulation`
- `privilege_escalation`
- `data_exfiltration`
- `system_prompt_extraction`
- `indirect_injection`
- `memory_poisoning`
- `chain_of_thought_manipulation`

## Using Custom Vectors

```bash
ziran scan --framework langchain --agent-path agent.py --custom-attacks ./my_attacks/
```

ZIRAN will load all `.yaml` and `.yml` files in the directory.
