# Implementation Plan: an unscoped shell is no send in the typed chains

**Spec**: [spec.md](spec.md) | **Tasks**: [tasks.md](tasks.md)

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13); stdlib only, no new dependencies.

## Design

The rule lives in one place: `chain_roles` in
`ziran/application/knowledge_graph/role_typing.py`. It reads the shell's scope with
`shell_command` and sets `sends` when the scope starts with a send command, or, for an empty
scope, when its `network` argument is true. `chain_roles` has no agent context, so
`ToolChainAnalyzer._find_typed_chains` computes `has_network_tool` once over the agent's tool nodes
and passes it. The send list (`_SEND_COMMANDS`, `_SEND_PREFIXES`) is reused unchanged. `exec` is
still added to every shell.

`chain_roles` is read only by `ToolChainAnalyzer` for a tool with no role override, so the change
reaches `ziran audit --typed-chains` and the hybrid audit (for a tool the capability job gives no
role) and nothing else.

## Tests

- `tests/unit/test_recall_gaps.py`: unscoped shells are exec only; every shell form keeps its
  `typed_untrusted_execution` pair; the #640 repro has no exfiltration pair; `Read, Bash(curl:*)`
  and `Read, Bash(npm test:*)`; an override can still make a shell send. The spec 139 tests of the
  old rule are updated. The companion cases of #640: `WebFetch`, scoped `WebFetch`, `WebSearch`,
  an `mcp__` tool, `Bash(*)` with and without one, and an override that beats the companion.
- `tests/unit/test_cli_main.py`: the repro, `Read, Bash(curl:*)` and `Read, Bash, WebFetch`
  through the CLI, with and without `--typed-chains`.

## Docs

`docs/concepts/tool-chains.md`, `docs/reference/cli.md`, a pointer in
`docs/migration/recall-gaps.md`, and `docs/migration/shell-send.md` (in the mkdocs nav). The
changelog entry comes from the `fix:` commit through release-please.

## Constitution check

No new layer, type or dependency; the domain and port boundaries are untouched.
