# Implementation Plan: spec 203, within-agent evidence for the typed exfiltration row

**Branch**: `feat/203-within-agent-precision` | **Date**: 2026-12-22 | **Spec**: [spec.md](spec.md)

## Summary

Two decisions about a shell's egress proof, both in the role resolution that the typed chains
already read. A shell scoped to `npx <local check>` gets the weak proof an unscoped shell has
when nothing supports it. An MCP tool supports an unscoped shell only when it is a wildcard or
server-level grant or its roles hold source or egress. Rows change tier through the existing
fact model; nothing else is touched. About fifteen changed lines in two files, one new test file.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Dependencies**: none new
**Testing**: unit tests on constructed agent definitions; no network, no private data
**Constraints**: default audit output unchanged; no new option, field or reason code; no
measurement from labelled data in this repository while G-12 stands

## Constitution check

| Principle | How the plan meets it |
|---|---|
| I. Hexagonal | the word list and `has_network_tool` stay in `ziran/domain`; the proof choice stays in `ziran/application/knowledge_graph` |
| II. Type safety | one keyword argument with a `Mapping` type; mypy strict |
| III. Tests | tests first per `tasks.md`; unit markers |
| IV. Async-first | no I/O |
| V. Extensibility | no new port |
| VI. Simplicity | no new option, no new enum value, no parser: the existing split of a scoped command into words is reused |

No violations.

## What the code does today (read at `5c783819`)

1. `chain_evidence.resolve_roles` builds each tool's role proofs. For a shell it calls
   `code_egress(graph, tool, names)`.
2. `code_egress`, for a scoped shell, returns `proof("egress", "scope")` when `chain_roles` gives
   the tool the egress role, which it does when the command's first word is in `_SEND_COMMANDS`
   (`npx` among them) or its first words are in `_SEND_PREFIXES`.
3. `code_egress`, for an unscoped shell, looks for another tool `u` with
   `has_network_tool([name of u])`. With one it returns a `SupportedRole` naming it. Without one
   it returns `proof("egress", "unknown", "runtime_arguments")`, and `fact_strength` makes every
   fact with that proof possible.
4. `has_network_tool` is true for any `mcp__` tool, for `WebFetch` and `WebSearch`, and for a tool
   that maps to `http_request` or `browse_url`. Its only caller outside the re-export in
   `role_typing.py` is `code_egress`.
5. A row whose role facts include a possible one is in the possible tier (`reduce_facts`,
   `split_tiers`). `agent_chains` returns the evidenced tier, and the audit's CC001 findings are
   built from it.

## Changes by path

| Path | Change | Lines |
|---|---|---|
| `ziran/domain/tool_roles.py` | `LOCAL_CHECKS` frozenset beside `_SEND_COMMANDS`; `has_network_tool(tool_ids, overrides=None)` counts an `mcp__` tool only when `"*" in t`, the id has no operation part, or its roles (the override, else `chain_roles`) hold `source` or `egress` | 192, plus about 12 |
| `ziran/application/knowledge_graph/chain_evidence.py` | `code_egress`: for a scoped command whose words are `npx`, then a word in `LOCAL_CHECKS`, return `proof("egress", "unknown", "runtime_arguments")`; pass the overrides and the tool's summary roles to the companion test | 357, plus about 8 |
| `ziran/application/knowledge_graph/role_typing.py` | re-export unchanged | 0 |
| `tests/unit/test_within_agent_evidence.py` | new: the scenarios and invariances of the spec | about 150 |
| `tests/unit/test_recall_gaps.py` | the one spec 167 case that pairs an unscoped shell with a named MCP tool without a read verb is updated to the new tier | 592, a few lines. Exception: wiring only |
| `docs/migration/within-agent-evidence.md`, `docs/migration/shell-send.md`, `docs/concepts/tool-chains.md`, `docs/reference/cli.md` | one migration page; one sentence each where the companion rule and the send-command list are stated | small |

The shape of the two edits, prototyped on a scratch copy and probed on sixteen constructed
definitions (typed rows change tier only for the targeted exfiltration rows; every other typed
row and the whole untyped output are identical):

```python
# chain_evidence.code_egress, scoped shell
if command and (words := command.replace(":*", " ").replace("*", " ").split()):
    if words[0] == "npx" and words[1:2] and words[1] in LOCAL_CHECKS:
        # shortcut: one runner and a closed list of check tools, widen when another runner
        # or a payload-channel model is specified
        return proof("egress", "unknown", "runtime_arguments")
    return proof("egress", "scope") if "egress" in chain_roles(t) else None
```

```python
# tool_roles.has_network_tool, the mcp__ term
t.startswith("mcp__") and ("*" in t or t.count("__") < 2 or roles(t) & {"source", "egress"})
```

`roles(t)` is the override when the caller has one, else `chain_roles(t, summary=...)`, so a
catalogue summary's metadata roles count. The builder greps every caller of `has_network_tool`,
`chain_roles` and `code_egress` before editing and keeps `tool_roles`, `keyword_roles` and the
trifecta legs unchanged.

## Order

1. Tests of stories 1 to 3 and the invariances, failing.
2. `LOCAL_CHECKS` and the `code_egress` branch (story 1).
3. The companion condition and its override path (story 2).
4. Report fixtures for `--tier all` and the default audit (story 3).
5. Docs and the migration page.
6. Hand the merged commit sha to ziran-paper for the measurement of spec.md's last section.

## Risks

- `npx` with a check tool can still run a plugin that sends. The row stays visible as possible,
  and the reason says the answer depends on arguments.
- A sending MCP tool with an opaque name stops supporting the shell. It was already not a sink.
  The capability job's override or a catalogue summary restores it.
- Spec 167's acceptance scenario 7 listed `Read, Bash, mcp__server__tool` as an evidenced row.
  This spec replaces that one case; the migration page says so.
