# Implementation Plan: spec 203, within-agent evidence for the typed exfiltration row

**Branch**: `feat/203-within-agent-precision` | **Date**: 2026-12-22 | **Spec**: [spec.md](spec.md)

## Summary

Only a simple, open `npx tsc` grant can move a typed disclosure row to possible.
At the audit boundary, exclude skills, inherited tools and declared grants that
let the agent change the local compiler. In the policy search, replace only the
required sink fact on qualifying rows. All shared role proofs stay intact.
Spec 167 still governs unscoped shells and their network companions.

The first draft of this plan changed the shell's egress proof in the shared role resolution.
The review showed that this leaks: session rows were demoted across hand-offs, and role
evidence, destination evidence and promotion hints changed on execution and action rows. The
row-scoped form replaces it.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Dependencies**: none new (`re` from the standard library)
**Testing**: unit tests on constructed agent definitions, comparing full serialised output with
the rule on and off; no network, no private data
**Constraints**: default audit output unchanged; no new user option, field or reason code; no
measurement from labelled data in this repository while G-12 stands

## Constitution check

| Principle | How the plan meets it |
|---|---|
| I. Hexagonal | the predicate is pure and sits with the other role evidence in `ziran/application/knowledge_graph`; `ziran/domain` is not touched |
| II. Type safety | typed signature, no dict of loose data; mypy strict |
| III. Tests | tests first per `tasks.md`; unit markers |
| IV. Async-first | no I/O |
| V. Extensibility | no new port |
| VI. Simplicity | one predicate, one call site, one constructor keyword that only `agent_analysis` sets, from the existing `declared_tools`; no user option and no new enum value |

No violations.

## What the code does today (read at `5c783819`)

1. `chain_evidence.resolve_roles` builds each tool's role proofs per scope, keyed by node id. An
   override is combined with the summary's metadata roles before the code-specific handling.
   For a shell it calls `code_egress`.
2. `code_egress`, for a scoped shell, returns `proof("egress", "scope")` when the command's
   first word is in `_SEND_COMMANDS` (`npx` among them). For an unscoped shell it returns a
   `SupportedRole` naming the first tool for which `has_network_tool` is true (any `mcp__` tool
   counts), with detail `restricted_support` when a guard restricts that support, and
   `proof("egress", "unknown", "runtime_arguments")` when there is none.
3. Those proofs are read by every row that touches the tool: typed and catalogue rows, the
   role evidence copied into each row, the destination of a delivery use, and session findings.
4. `ToolChainAnalyzer._policy_chains` builds the typed rows of tools in a context. For a
   `disclosure` endpoint it takes `b_proofs["egress"][0]` as the sink's required fact, and
   `apply_facts` reduces the facts to the row's tier, its `facts` and, for a possible row, its
   `promote_by`.
5. `agent_analysis` builds one graph and one analyzer per agent. `session_chains` builds its own.
6. `fact_strength` makes a role fact with source `unknown` and detail `runtime_arguments`
   possible, with that reason.
7. At the base: a fully fixed `npx` command has no exfiltration row. `Bash(*)` is an unscoped
   shell whose inventory the audit marks unresolved with reason code `wildcard`. An agent with
   a lone `*` inherits and gets that same reason code, and an inheriting agent's inventory can
   hold scoped grants from a snapshot. `declared_tools(agent)` is None exactly when the agent
   inherits.
8. `apply_facts` builds a row's path from its tools and from each fact's `supported_by`, and
   lists in `evidence.guards` every guard that matches a tool on the path.

## Changes by path

| Path | Change |
|---|---|
| `ziran/application/knowledge_graph/chain_evidence.py` | Match the original shell command with `_LOCAL_CHECK` in `weak_send(tool, chosen)`. |
| `ziran/application/knowledge_graph/chain_analyzer.py` | In `_policy_chains`, use the existing `runtime_arguments` proof for a qualifying disclosure row. |
| `ziran/application/static_analysis/claude_code_audit.py` | Set `within_agent` for typed audits of non-skill agents with declared tools that pass the write check. |
| `tests/unit/test_within_agent_evidence.py` | Compare full rows, ordering, guard evidence and CLI output. |
| `tests/unit/test_recall_gaps.py` | Keep both spec 167 cases with `mcp__server__tool` evidenced. |
| `docs/migration/within-agent-evidence.md` | Explain the compiler rule and link it from the shell migration, tool chains and CLI pages. |

Check the declared list once per agent. A grant for `Write`, `Edit`, `MultiEdit`
or `NotebookEdit`, including a scoped grant, disables the rule. Use `shell_command`
to recognize unscoped shells, including `Bash(*)` and other clients' aliases.
A scoped shell such as `Bash(gh *)` leaves the rule enabled.

Match the command before wildcard normalisation. Require a scope proof with no
independent egress evidence from a role override or summary metadata. Keep MCP
network evidence and guards unchanged regardless of the server or operation name.

## What the prototype showed

Thirty constructed definitions, full serialised output compared (timestamps removed):

- With the rule off, typed output equals the base on all thirty.
- With the rule on, untyped output equals the base on all thirty.
- With the rule on, typed output differs only on rows the spec targets, and only in `tier`,
  `evidence.facts` and `evidence.promote_by`. One already-possible row into a targeted sink
  changed its facts and hints and kept its tier.
- Unchanged, as required: compound and substituted commands, `npx -y tsc*`, `npx tsc-foo*`, an
  unknown tool, bare `npx`, a fully fixed command (no row), `npm run`, `gh`; a read-verb MCP
  companion alone or beside an unrelated one, MCP wildcard and server-level grants, `WebFetch`
  beside an unrelated tool, an inherited set, catalogue rows.
- The second security review narrowed the implementation after this prototype.
  The tests now require unchanged MCP rows and compiler rows beside write tools.

The prototype is not committed. The session comparison was not prototyped; it holds by
construction because `session_chains` does not pass the keyword, and T007 tests it.

## Order

1. Restore the spec 167 expectations and write failing tests for the compiler guard.
2. Remove the MCP branch and keep only the compiler check in `weak_send`.
3. Apply the write check in `agent_analysis` and simplify the call in `_policy_chains`.
4. On and off comparisons for session, catalogue, inherited and default outputs (story 3).
5. Docs and the migration page.
6. Hand the merged commit sha to ziran-paper for the measurement of spec.md's last section.

## Risks

- `npx` can resolve a different executable, and `npx tsc*` admits a longer
  command with that prefix. The row stays visible as possible, and the reason says the answer
  depends on arguments.
- A demoted row's `role_evidence` still shows the tool's `scope` proof while its `facts` show the
  weak one. The first describes the tool and the second the row; the contract says so.
