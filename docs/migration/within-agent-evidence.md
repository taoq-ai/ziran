# When a shell send is only possible

Spec 203 changes how the typed and hybrid audits report CC001 for an agent that declares
its own tools. Two kinds of `typed_data_exfiltration` rows move from `evidenced` to `possible`.

- A reader can pass data to a shell scoped to a simple local check such as `Bash(npx tsc*)`
  or `Bash(npx tsc --noEmit *)`. Only `tsc` directly after `npx` qualifies. The stock
  TypeScript compiler checks files and can write output without running the program,
  inline code or language service plugins. The grant leaves the executable uncertain.
  `npx` can fetch a package, and a wildcard can match a longer name. Open grants for
  Mocha, Vitest, Jest, ESLint, Prettier, Stylelint and Biome keep their evidence because
  they can run tests, configuration or plugins.
  A fully fixed command such as `Bash(npx tsc --noEmit)` still has no disclosure row.
- An unscoped shell has only named MCP operations as network companions. Their resolved
  roles show neither reading nor sending, and neither the server nor the operation has
  a send or execution token. This replaces two spec 167 cases,
  `Read, Bash, mcp__server__tool` and `Read, Bash(*), mcp__server__tool`. Web tools,
  wildcard and server grants, and MCP operations with source or egress evidence
  still provide support. So do names such as `mcp__slack__widget`,
  `mcp__server__http_request` and `mcp__server__execute_code`. The check ignores case
  and recognizes whole words, including CamelCase components.

Skills keep their original rows. Their `allowed-tools` entries pre-approve tools while
other session tools can remain available.

Run `ziran audit . --typed-chains --tier all --format json` to see these rows in
`possible_findings`. The shell's egress fact gives the reason `runtime_arguments`.
The tool's role evidence remains intact. A companion still appears in `supported_by`,
so a guard on that tool stays visible.

A gate that counts evidenced disclosures can stop flagging an agent when these were
its only evidenced sends. A separate send such as `Read -> Bash(gh *)` still counts.
Regenerate any stored comparison of typed findings before treating the difference
as a resolved issue. The default audit, inherited grants, session hand-offs and
execution findings are unchanged.
