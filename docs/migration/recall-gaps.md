# Migration: inherited tool sets are chained again

**Applies to:** the first release that holds spec 139. Not breaking: it adds findings.

## What changed in `ziran audit`

- **An agent with no `tools` key (or `tools: "*"`) gets chain rows again.** They are the chains of Claude Code's
  built-in tools, less the tools its `disallowedTools` key names. MCP tools the parent session adds are still unknown
  and not chained. `SA007` still reports the agent. A `disallowedTools` list that holds `*` is ignored, as Claude Code
  ignores it.
- **A malformed `disallowedTools` value** (a number, a mapping, a list with a non-string) is ignored, the agent is
  audited over its whole tool set, and a `CC000` row points at the key's line.
- **With `--typed-chains`, more tools can send.** A shell that can send (`Bash` or `PowerShell`, unscoped or scoped to
  `curl`, `wget`, `gh`, `ssh`, `scp`, `rsync`, `npx`, bare `git` or `npm`, or `npm run`), `WebSearch`, and a tool that
  publishes an issue or a comment take the egress role. Other clients' names for the built-ins (`runCommands`,
  `run_command`, lowercase `read`, `fetch` and others) add the built-in's roles to their own.

## What you will see

An audit gate that passed on an agent with no `tools` key can now fail on its `CC001` and `LT001` rows. An existing
`--baseline` reports a `BL003` row for each of those chains, since the baseline was recorded when the agent had none.

## What to do

Give each agent an explicit `tools` list, or accept the rows with `ziran audit --write-baseline`.

## What did not change

Scan goals (`canary_egress`) judge tool calls by the name rules as before: a local `Bash` call is not an egress sink
there. The blast radius and the lethal trifecta legs keep their word rules.
