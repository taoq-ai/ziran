# Contract: CC001 rows after spec 203

No new option, field or enum value. The change is which tier two kinds of
`typed_data_exfiltration` row are in. It applies wherever typed chains are built:
`ziran audit --typed-chains` and the hybrid audit. The default audit is unchanged.

## Rows that move from evidenced to possible

| Definition holds | Row | Before | After |
|---|---|---|---|
| a reader and a shell scoped to `npx <tool>`, `<tool>` in the local-check list | reader to that shell, `typed_data_exfiltration` | evidenced | possible |
| a reader, an unscoped shell, and as the only network tool one or more named MCP operations with neither the source nor the egress role | reader to the shell, `typed_data_exfiltration` | evidenced | possible |

The local-check list is `tsc`, `eslint`, `prettier`, `biome`, `stylelint`, `vitest`, `jest`,
`mocha`.

## What a moved row carries

The row's shape is the one a possible row has today. Its shell egress role fact reads:

```json
{"kind": "role", "claim": "egress", "source": "unknown", "detail": "runtime_arguments",
 "strength": "possible", "reason": "runtime_arguments"}
```

`reason` is an existing value of the demotion reasons. The row's `tools`, `vulnerability_type`,
`risk_level`, flow record and role evidence for the other tool are unchanged.

## What does not change

- `typed_untrusted_execution` and `typed_high_impact_action` rows of the same definitions.
- Any definition with another evidenced send: a web tool, an MCP tool that reads or sends, a
  wildcard or server-level MCP grant, a shell scoped to a send command.
- The default `ziran audit` output, the lethal trifecta finding, the blast radius, SA003 and
  SA007.
- The number of rows over both tiers. `--tier all` lists every row that was listed before.

## For consumers

- A CI gate that counts evidenced CC001 findings sees fewer for the two cases above. A gate on
  `--tier all` sees the same count.
- A stored baseline made with typed chains before this change can show the moved rows as
  resolved in the evidenced tier. Regenerate it, as the migration page says.
- A role override for a tool still decides that tool's roles.
