# Implementation Plan: an unscoped shell is no send in the typed chains

**Spec**: [spec.md](spec.md) | **Tasks**: [tasks.md](tasks.md)

## Technical context

Python 3.11+ (CI matrix 3.11, 3.12, 3.13); stdlib only, no new dependencies.

## Design

The rule lives in one place: `chain_roles` in
`ziran/application/knowledge_graph/role_typing.py`. It reads the shell's scope with
`shell_command` and sets `sends` when the scope is empty or starts with a send command. The fix
drops the empty-scope case: `sends = bool(words) and (...)`. The send list (`_SEND_COMMANDS`,
`_SEND_PREFIXES`) is reused unchanged. `exec` is still added to every shell.

`chain_roles` is read only by `ToolChainAnalyzer` for a tool with no role override, so the change
reaches `ziran audit --typed-chains` and the hybrid audit (for a tool the capability job gives no
role) and nothing else.

## Tests

- `tests/unit/test_recall_gaps.py`: unscoped shells are exec only; every shell form keeps its
  `typed_untrusted_execution` pair; the #640 repro has no exfiltration pair; `Read, Bash(curl:*)`
  and `Read, Bash(npm test:*)`; an override can still make a shell send. The spec 139 tests of the
  old rule are updated.
- `tests/unit/test_cli_main.py`: the repro and `Read, Bash(curl:*)` through the CLI, with and
  without `--typed-chains`.

## Docs

`docs/concepts/tool-chains.md`, `docs/reference/cli.md`, a pointer in
`docs/migration/recall-gaps.md`, and `docs/migration/shell-send.md` (in the mkdocs nav). The
changelog entry comes from the `fix:` commit through release-please.

## Constitution check

No new layer, type or dependency; the domain and port boundaries are untouched.
