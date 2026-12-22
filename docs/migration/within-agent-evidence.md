# When a shell send is only possible

Spec 203 changes how the typed and hybrid audits report CC001 for an agent that declares
its own tools. With `Read, Bash(npx tsc *)`, the `typed_data_exfiltration` row moves
from `evidenced` to `possible`. This also applies to simple forms such as
`Bash(npx tsc*)` and `Bash(npx tsc --noEmit *)`. The stock compiler checks files
without running the program. The grant leaves the executable and arguments open.

The row stays evidenced if the agent also declares `Write`, `Edit`, `MultiEdit`,
`NotebookEdit` or an unscoped shell such as `Bash` or `Bash(*)`. These tools can
let the agent change the local compiler that `npx` runs. A scoped command such as
`Bash(gh *)` keeps its own evidence and leaves the compiler rule in effect.

A fixed `Bash(npx tsc --noEmit)` still has no disclosure row. Open grants for Mocha,
Vitest, Jest, ESLint, Prettier, Stylelint and Biome keep their evidence.
So do `Read, Bash, mcp__server__tool` and its `Bash(*)` variant. A remote MCP
call sends arguments to a server regardless of the tool's name.

Skills keep their original rows. Their `allowed-tools` entries pre-approve tools while
other session tools can remain available.

Run `ziran audit . --typed-chains --tier all --format json` to see these rows in
`possible_findings`. The shell's egress fact gives the reason `runtime_arguments`.
The tool's role evidence remains intact.

A gate that counts evidenced disclosures can stop flagging an agent when these were
its only evidenced sends. A separate send such as `Read -> Bash(gh *)` still counts.
Regenerate any stored comparison of typed findings before treating the difference
as a resolved issue. The default audit, inherited grants, session hand-offs and
execution findings are unchanged.
