# Feature Specification: an unscoped shell is no send in the typed chains

**Feature Branch**: `fix/167-shell-send`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-SHELL-SEND (goal G-16), fixes #640

## The promise in our own words

Spec 139 (fix 2) gave a shell the egress role in the typed chains when it was unscoped or scoped
to a send command. An agent with a read tool and an unscoped `Bash` therefore got a
`typed_data_exfiltration` chain under `ziran audit --typed-chains` and in the hybrid audit. Most
agents that build and test code declare exactly that, so the rule flags most of them.

The owner chose option 2 of #640 (2026-12-09): an unscoped shell is never a send. Only a shell
scoped to a send command from the list spec 139 already keeps (`curl`, `wget`, `gh`, `ssh`, `scp`,
`rsync`, `npx`, bare `git` or `npm`, `npm run`) keeps the egress role. Every shell keeps the exec
role, so its `typed_untrusted_execution` chains do not change. `WebSearch` stays a send (a separate
question). The default audit is untouched.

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

## Requirements

- **FR-001**: `chain_roles` adds `egress` to a shell only when its scope's first words are in the
  existing send list. An empty scope (unscoped, or `*` alone) adds none.
- **FR-002**: `chain_roles` still adds `exec` to every shell.
- **FR-003**: `tool_roles`, `keyword_roles`, scan goals, blast radius and trifecta legs are not
  changed.
- **FR-004**: the docs and a migration page say what `--typed-chains` and the hybrid audit report
  differently. They quote no evaluation figures.

## Assumptions

- Other clients' shell names (`runCommands`, `run_command`, `runInTerminal`) are unscoped shells, so
  they lose the egress role too: option 2 says an unscoped shell is never a send, and spec 139 typed
  them as `Bash`. Overturn: the owner wants them kept as sends.
- `Bash(*)` and `PowerShell(*)` are unscoped (the scope holds no command). Overturn: a reason to read
  `*` as any send command.
