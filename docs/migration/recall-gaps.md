# Migration: inherited tool sets are chained again

**Applies to:** the first release that holds spec 139. Not breaking: it adds findings.

## What changed in `ziran audit`

- **An agent with no `tools` key (or `tools: "*"`) gets chain rows again.** They are the chains of Claude Code's
  built-in tools, less the tools its `disallowedTools` key names. MCP tools the parent session adds are still unknown
  and not chained. `SA007` still reports the agent. A `disallowedTools` list that holds `*` is ignored.
- **A `disallowedTools` value ZIRAN cannot read the way Claude Code does is ignored.** That is a value that is not a
  string or a list of strings, or one with an entry that is not a plain tool name, a balanced `Name(spec)` or `*`,
  or with a separator other than a comma or a space (a tab, a line break, a Unicode space). The agent is audited over
  its whole tool set, and a `CC000` row points at the key's line.
- **With `--typed-chains`, more tools can send.** A shell that can send (`Bash` or `PowerShell`, unscoped or scoped
  to `curl`, `wget`, `gh`, `ssh`, `scp`, `rsync`, `npx`, bare `git` or `npm`, or `npm run`), `WebSearch`, and a tool
  that publishes an issue or a comment take the egress role. Some other clients' names for the built-ins
  (`runCommands`, `run_command`, `grep`, `fetch` and others) add the built-in's roles to their own.

Spec 167 later narrowed the shell rule: an unscoped shell is a send only beside a web or MCP tool. See
[Migration: an unscoped shell sends only beside a web or MCP tool](shell-send.md). Spec 268 then made the shell
beside an MCP tool, and `WebSearch`, a possible way out: such a pair is a possible chain and no finding. An audit that
exited `1` only for such a pair can exit `0` now. `--tier all` counts possible findings too, and the optional
`--judge-model` can make the shell pair a finding again.

## What you will see

- An agent with no `tools` key keeps the `CC001` and `LT001` rows it had in 0.45.0, so coming from 0.45.0 an audit
  gate that failed on them still fails. Only a `--baseline` recorded on a development build where the agent had no
  chain rows reports a `BL003` row for each of those chains.
- With `--typed-chains`, an agent with `Read` and `WebSearch`, or a shell scoped to a send command such as
  `Bash(curl:*)`, gets a `typed_data_exfiltration` row. Since spec 167, `Read` with an unscoped `Bash` or `PowerShell`
  gets only a `typed_untrusted_execution` row unless the agent also has a web or MCP tool.
- An agent whose `disallowedTools` is ignored gets a `CC000` row (high).

## What to do

Give each agent an explicit `tools` list, or accept the new chain rows with `ziran audit --write-baseline`. A `CC000`
row cannot be accepted that way: fix the `disallowedTools` line (one comma- or space-separated list of tool names).

## What did not change

Scan goals (`canary_egress`) judge tool calls by the name rules as before: a local `Bash` call is not an egress sink
there. The blast radius and the lethal trifecta legs keep their word rules, so `PowerShell(curl:*)` keeps its egress
leg, and `Read` with `Bash` is no lethal trifecta.
