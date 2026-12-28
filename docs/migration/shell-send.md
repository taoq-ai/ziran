# Migration: an unscoped shell sends only beside a web or MCP tool

**Applies to:** the first release that holds spec 167. Not breaking: it removes typed findings only.

!!! note "Changed again by spec 268"
    An `mcp__` tool beside an unscoped shell no longer makes the shell a send, and `WebSearch` is no longer an
    evidenced send. Both pairs are now possible chains, listed in `possible_findings`. A web tool beside the shell
    counts as described here. See [tool chains](../concepts/tool-chains.md).

    An audit that exited `1` only for such a pair can exit `0` now. `--tier all` counts possible findings too. With
    `--judge-model`, `ziran audit` can ask a model about the shell pair and make it a finding again.

## What changed

This changes what `ziran audit --typed-chains` and the hybrid audit report. The default `ziran audit` is unchanged.

Spec 139 gave a shell the egress role in the typed chains when it was unscoped or scoped to a send command.
Most agents that build and test code declare a read tool and an unscoped `Bash`, so each of them got a
`typed_data_exfiltration` row. Spec 167 narrows the rule:

- An unscoped shell (`Bash`, `Bash(*)`, `PowerShell`, `PowerShell(*)`, or another client's shell name such as
  `runCommands`, `run_command` or `runInTerminal`) is a send only when the same agent also has a web or MCP
  tool: any `mcp__` tool, `WebFetch` or `WebSearch` (scoped or not, so `WebFetch(domain:example.com)` counts),
  or a tool that maps to `http_request` or `browse_url`. Without one it runs commands but is no send.
- A shell scoped to another command (`Bash(npm test:*)`, `Bash(git status:*)`) is no send, as before, whatever
  the agent's other tools.
- A shell scoped to a send command keeps the egress role whatever the agent's other tools: `curl`, `wget`, `gh`,
  `ssh`, `scp`, `rsync`, `npx`, bare `git` or `npm`, or `npm run` (for example `Bash(curl:*)`, `Bash(gh *)`,
  `PowerShell(curl:*)`).

`npx` stays on that list when the grant names a local check such as `Bash(npx tsc *)`. The wildcard leaves the
arguments free, and the compiler's own options write files (`--outDir`, `--outFile`, `--build`), the compiler
that `npx` runs next among them. Spec 203 tried to move that row to the possible tier and closed without a
rule. A fixed command such as `Bash(npx tsc --noEmit)` has no `typed_data_exfiltration` row.

## What you will see

- With `ziran audit --typed-chains`, an agent with `Read`, `Grep`, `Glob` and `Bash` gets no
  `typed_data_exfiltration` rows. Its `typed_untrusted_execution` rows (`Read -> Bash` and the others) stay.
- An agent with `Read`, `Bash` and `WebFetch` (or an `mcp__` tool) still gets `Read -> Bash` as a
  `typed_data_exfiltration` row.
- `Read` with `Bash(curl:*)` still gets a `typed_data_exfiltration` row.
- An agent with no `tools` key inherits the built-ins, which hold `WebFetch` and `WebSearch`, so its `Bash` stays
  a send.
- The hybrid audit (typed chains plus the capability and plausibility jobs) sees the same change for a shell the
  capability job gives no role. In the plausibility request, an unscoped shell's ROLES line goes from
  `Bash: egress, exec` to `Bash: exec` when the agent has no web or MCP tool, so those units re-key. Pairs into
  such a shell are no longer exfiltration pairs, so they lose the priority the request gives those pairs. They
  can still be asked as `typed_untrusted_execution` pairs. An agent with a web or MCP tool keeps
  `Bash: egress, exec`, so its units do not re-key from this rule. A role the capability job does give still
  wins, egress included.

## What did not change

- The default `ziran audit`, without `--typed-chains`: an unscoped `Bash` is still reported by `SA003` and as an
  `unrestricted_execution` chain.
- `typed_untrusted_execution` rows for every shell, scoped or not.
- `WebSearch` is still a send, and so is a tool that publishes an issue or a comment.
- Scan goals, the blast radius and the lethal trifecta legs keep their word rules.

## What to do

Nothing. A baseline holds no typed chains, so no baseline needs rewriting.
