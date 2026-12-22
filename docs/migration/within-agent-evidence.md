# When a shell send is only possible

Spec 203 changes how the typed and hybrid audits report CC001 for an agent that declares
its own tools. Two kinds of `typed_data_exfiltration` rows move from `evidenced` to `possible`.

- A reader can pass data to a shell scoped to a simple local check such as `Bash(npx tsc*)`
  or `Bash(npx tsc --noEmit *)`. The check must follow `npx` directly and be one of
  `tsc`, `eslint`, `prettier`, `biome`, `stylelint`, `vitest`, `jest` or `mocha`.
  Plain arguments and a single trailing wildcard leave room for runtime behavior.
  A fully fixed command such as `Bash(npx tsc --noEmit)` still has no disclosure row.
- An unscoped shell has only named MCP operations as network companions, and their
  resolved roles show neither reading nor sending. This replaces two spec 167 cases,
  `Read, Bash, mcp__server__tool` and `Read, Bash(*), mcp__server__tool`. Web tools,
  wildcard and server grants, and MCP operations with source or egress evidence
  still provide support.

Run `ziran audit . --typed-chains --tier all --format json` to see these rows in
`possible_findings`. The shell's egress fact gives the reason `runtime_arguments`.
The tool's role evidence remains intact. A companion still appears in `supported_by`,
so a guard on that tool stays visible.

A gate that counts evidenced disclosures can stop flagging an agent when these were
its only evidenced sends. A separate send such as `Read -> Bash(gh *)` still counts.
Regenerate any stored comparison of typed findings before treating the difference
as a resolved issue. The default audit, inherited grants, session hand-offs and
execution findings are unchanged.
