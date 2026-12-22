# Contract: CC001 rows after spec 203

No new option, field or enum value. The change is the tier of some `typed_data_exfiltration`
rows in the audit of one agent's own declared tool set, under `ziran audit --typed-chains` and
in the hybrid audit's per-agent rows. An agent declares its tool set when its file has a `tools`
key that is not a lone `*`. Skills stay outside both rules because `allowed-tools` only
pre-approves tools.

## Rows the rule targets

| Definition holds | Row | Before | After |
|---|---|---|---|
| a reader and a shell scoped to a simple `npx tsc` command with open trailing arguments | reader to that shell, `typed_data_exfiltration` | evidenced | possible |
| a declared tool set with a reader, an unscoped shell, and as the only network tool one or more named MCP operations with resolved roles, no `source` or `egress` evidence and no FR-003 token in the server or operation | reader to the shell, `typed_data_exfiltration` | evidenced | possible |
| either of the above, and the row's source is itself only a possible source | the same pair | possible | possible |

Only `tsc` qualifies. The stock compiler can check files and write output without executing
project or inline code, tests or language service plugins. The grant cannot pin the binary
that `npx` resolves or exclude a package download. See [sources and limits](../research.md#security-review).
A simple command has no shell operator, substitution, redirection, quote or second wildcard,
and no option before the tool word. Open grants for Mocha, Vitest, Jest, ESLint, Prettier,
Stylelint and Biome keep their evidence because they can run tests, configuration or plugins.

For `mcp__<server>__<operation>`, either field can preserve the shell's evidence.
A whole token from [FR-003](../spec.md#functional-requirements) matches case-insensitively,
including at CamelCase boundaries. For example, `mcp__slack__widget` and
`mcp__server__execute_code` preserve the evidence even beside `mcp__server__widget`.
This check gives the companion no new role.

## Fields that may change on a targeted row

| Field | Change |
|---|---|
| `tier` | `evidenced` to `possible`, or unchanged when already `possible` |
| `evidence.facts` | the sink's egress role fact keeps its `supported_by` and changes `source`, `detail`, `confidence`, `strength` and `reason` to the values below; other facts are unchanged |
| `evidence.promote_by` | present, with the hint for that fact |

```json
{"kind": "role", "claim": "egress", "source": "unknown", "detail": "runtime_arguments",
 "confidence": 0.0, "strength": "possible", "reason": "runtime_arguments",
 "supported_by": "mcp__server__widget"}
```

`supported_by` is present only on a companion row, as before the change. It stays so that the
companion remains on the row's path: a guard on the companion alone, such as an ask rule, is
still listed in the row's `evidence.guards` and on the CC001 finding.

`reason` is an existing value of the demotion reasons. Every other field of a targeted row is
byte-equal: `tools`, `vulnerability_type`, `risk_level`, `risk_score`, the flow record,
`sink_ports`, the destination record, `roles`, `role_source`, `role_evidence`, fingerprints and
`evidence.guards`. `role_evidence` describes the tool and still shows its `scope` proof; `facts` describes
the row.

## Rows and outputs that do not change

Byte-equal before and after:

- every row the table above does not name, including the `typed_untrusted_execution` and
  `typed_high_impact_action` rows of the same tools, and exfiltration rows into another sink of
  the same agent;
- catalogue rows (`data_exfiltration` and the other pattern types);
- session findings, with or without hand-offs;
- every row of an agent that inherits its tools (no `tools` key, or a lone `*`), whatever its
  inventory holds, snapshot grants included;
- the default `ziran audit` output, the lethal trifecta finding, the blast radius, SA003 and
  SA007.

No row is added or removed, so `--tier all` lists the same rows as before.

## The unit and its rows

A unit (one agent) is flagged for exfiltration when it has at least one evidenced exfiltration
row. A targeted row moves whether or not the unit has another evidenced row. So:

- a unit whose only evidenced exfiltration rows are targeted rows loses its flag;
- a unit with another evidenced send (a web tool, a shell scoped to a send command, an MCP tool
  that sends) keeps its flag, while its targeted row still moves to possible.

## For consumers

- A CI gate that counts evidenced CC001 findings sees fewer for targeted rows. A gate on
  `--tier all` sees the same count.
- A stored baseline made with typed chains before this change can show the moved rows as
  resolved in the evidenced tier. Regenerate it, as the migration page says.
- A role override for a tool still decides that tool's roles, and the rule does not apply to a
  shell whose egress comes from an override.
