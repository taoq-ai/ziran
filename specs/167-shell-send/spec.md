# Feature Specification: an unscoped shell sends only beside a web or MCP tool in the typed chains

**Feature Branch**: `fix/167-shell-send`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-SHELL-SEND (goal G-16), fixes #640

## The promise in our own words

Spec 139 (fix 2) gave a shell the egress role in the typed chains when it was unscoped or scoped
to a send command. An agent with a read tool and an unscoped `Bash` therefore got a
`typed_data_exfiltration` chain under `ziran audit --typed-chains` and in the hybrid audit. Most
agents that build and test code declare exactly that, so the rule flags most of them.

The owner chose rule 2 of the decision comment on #640 (2026-12-09), "Web or MCP companion". A
first change (#652) shipped the issue body's option 2 instead, "an unscoped shell is never a send";
the two lists number their options differently. This spec now holds the chosen rule: an unscoped
shell is a send only when the same agent also declares a network tool, which is any `mcp__` tool,
`WebFetch` or `WebSearch` (scoped or not), or a tool that maps to `http_request` or `browse_url`.
A shell scoped to a send command from the list spec 139 already keeps (`curl`, `wget`, `gh`, `ssh`,
`scp`, `rsync`, `npx`, bare `git` or `npm`, `npm run`) keeps the egress role whatever the agent's
other tools. Every shell keeps the exec role, so its `typed_untrusted_execution` chains do not
change. `WebSearch` stays a send (a separate question). The default audit is untouched.

## Acceptance scenarios

1. `tools: Read, Grep, Glob, Bash` with `--typed-chains`: no `typed_data_exfiltration` row; the
   three `typed_untrusted_execution` rows (`Read`, `Grep`, `Glob` to `Bash`) stay. Checked through
   the real CLI (`ziran audit agents/ --typed-chains --format json`).
2. `tools: Read, Bash(curl:*)`: the `typed_data_exfiltration` row stays.
3. `tools: Read, Bash(npm test:*)`: no egress, the execution row stays.
4. Every shell form (unscoped, `*`, scoped to a send or a local command, `PowerShell`, other
   clients' shell names) keeps its `typed_untrusted_execution` row.
5. The default `ziran audit` (no `--typed-chains`) gives the same rows as before for the repro.
6. A role override (the capability job's reply) still wins, in either direction.
7. `tools: Read, Bash, WebFetch`, `Read, Bash, mcp__server__tool` and
   `Read, Bash, WebFetch(domain:example.com)`: `Read -> Bash` is a `typed_data_exfiltration` row.
8. `tools: Read, Bash(*)` with no web or MCP tool: no `typed_data_exfiltration` row.

## Requirements

- **FR-001**: `chain_roles` adds `egress` to a shell when its scope's first words are in the
  existing send list. An empty scope (unscoped, or `*` alone) adds it only when the caller says the
  agent has a network tool (`network=True`).
- **FR-005**: `ToolChainAnalyzer` decides the network flag once per tool set
  (`has_network_tool`), so `ziran audit --typed-chains` and the hybrid audit apply the same rule.
- **FR-002**: `chain_roles` still adds `exec` to every shell.
- **FR-003**: `tool_roles`, `keyword_roles`, scan goals, blast radius and trifecta legs are not
  changed.
- **FR-004**: the docs and a migration page say what `--typed-chains` and the hybrid audit report
  differently. They quote no evaluation figures.

## Assumptions

- Other clients' shell names (`runCommands`, `run_command`, `runInTerminal`) are unscoped shells, so
  they follow the same companion rule: spec 139 typed them as `Bash`. Overturn: the owner wants them
  treated apart.
- `Bash(*)` and `PowerShell(*)` are unscoped (the scope holds no command). Overturn: a reason to read
  `*` as any send command.
- A client's name for a web built-in (`fetch`, `webfetch`, `githubRepo`) counts as a network tool,
  like the built-in it names. Overturn: a client name that reaches no network.
- The companion check reads tool names only, not role overrides: an MCP tool the capability job
  types as a reader still counts. Overturn: evidence that such agents cannot send.
