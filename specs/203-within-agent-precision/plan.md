# Implementation Plan: spec 203, within-agent evidence for the typed exfiltration row

**Branch**: `feat/203-within-agent-precision` | **Date**: 2026-12-22 | **Spec**: [spec.md](spec.md)

## Summary

One pure predicate decides whether a within-agent typed disclosure row's only evidence of a send
is a local-check prefix or companions that neither read nor send. The policy search asks it at
the one place where it picks the sink's egress fact for such a row, and only when the analyzer
was built by `agent_analysis` for an agent that declares its tools. A targeted row gets its own
proof weakened in the way the fact model already knows, so it lands in the possible tier and
keeps its support path. No tool's role proofs change, which is what keeps every other row
and every other analysis byte-equal. About forty lines in three files, one new test file.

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

| Path | Change | Lines |
|---|---|---|
| `ziran/application/knowledge_graph/chain_evidence.py` | `_LOCAL_CHECK` pattern and `weak_send(tool, chosen, scope) -> bool` | 357, plus about 26 |
| `ziran/application/knowledge_graph/chain_analyzer.py` | `declared_agent: bool = False` on `ToolChainAnalyzer.__init__`; in `_policy_chains`, for a `disclosure` row of such an analyzer, weaken the chosen sink proof in place when `weak_send` is true | 1,668, plus about 16. Exception: wiring only |
| `ziran/application/static_analysis/claude_code_audit.py` | `agent_analysis` passes `declared_agent=declared_tools(agent) is not None` | 748, plus 1. Exception |
| `ziran/domain/tool_roles.py`, `role_typing.py` | not touched | 0 |
| `tests/unit/test_within_agent_evidence.py` | new: the scenarios, the on and off comparisons, the pair tests | about 220 |
| `tests/unit/test_recall_gaps.py` | the two spec 167 cases at lines 253 and 254 (`Read, Bash, mcp__server__tool` and `Read, Bash(*), mcp__server__tool`) become possible | 592, two lines. Exception |
| `docs/migration/within-agent-evidence.md`, `docs/migration/shell-send.md`, `docs/concepts/tool-chains.md`, `docs/reference/cli.md` | one migration page; one sentence each where the companion rule and the send-command list are stated | small |

The predicate, as prototyped on a scratch copy:

```python
_LOCAL_CHECK = re.compile(
    r"npx (?:tsc|eslint|prettier|biome|stylelint|vitest|jest|mocha)(?![\w.-])"
    r"(?: [\w./=:@,+-]+)*(?: ?\*|:\*)"
)


def weak_send(tool: str, chosen: RoleEvidence, scope: Mapping[str, Proofs]) -> bool:
    """Whether a within-agent typed disclosure row's only evidence of a send is a local-check
    prefix or companions that neither read nor send (spec 203)."""
    command = shell_command(tool)
    if command is None or chosen.role != "egress" or chosen.source != "scope":
        return False  # no shell, or an override or another independent proof
    if command.replace(":*", "").replace("*", "").strip():  # scoped
        # shortcut: one runner and a closed list of check tools, widen with a payload model
        return not isinstance(chosen, SupportedRole) and bool(_LOCAL_CHECK.fullmatch(command))
    if not isinstance(chosen, SupportedRole) or chosen.detail:
        return False  # no companion support, or support a guard restricts

    def qualifies(u: str) -> bool:
        if not u.startswith("mcp__"):
            return has_network_tool([u])
        proofs = scope.get(u) or {}
        return "*" in u or u.count("__") < 2 or not proofs or bool({"source", "egress"} & set(proofs))

    return not any(qualifies(u) for u in scope if u != tool)
```

And the call in `_policy_chains`, where the row's sink fact is chosen:

```python
if sink_proof and self._declared_agent and policy == "disclosure" and weak_send(b, sink_proof[0], scope):
    # the same proof, weakened: its support stays on the path for guard evidence
    weak = sink_proof[0].model_copy(
        update={"source": "unknown", "detail": "runtime_arguments", "confidence": 0.0}
    )
    required.append((b, role_fact(b, weak)))
```

The pattern is matched against the original command, so a compound command, an option in the
operation position or a longer tool word does not match. `scope` is the resolver's output for
the sink's context, so overrides and summary metadata are already in it. The declaration test
is made once, in `agent_analysis`, with `declared_tools(agent)`, and it covers both branches of
the predicate; the inventory's reason code is not read. The builder greps every construction of
`ToolChainAnalyzer` and confirms that only `agent_analysis` passes the keyword.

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
- The arch gate's two failures reproduced on the earlier prototype and are gone in this one.
  With an ask rule on the unrelated companion alone, the demoted row's `evidence.guards` is
  equal with the rule on and off, and its weak fact keeps `supported_by`. For an agent with no
  `tools` key and for one with a lone `*`, each given snapshot grants that hold a scoped local
  check and an unrelated named MCP operation, every row is equal with the rule on and off.

The prototype is not committed. The session comparison was not prototyped; it holds by
construction because `session_chains` does not pass the keyword, and T007 tests it.

## Order

1. Update the two cases in `tests/unit/test_recall_gaps.py` and write the new tests, failing.
2. `weak_send` and its pattern (stories 1 and 2).
3. The keyword and the call in `_policy_chains`; `agent_analysis` passes it.
4. On and off comparisons for session, catalogue, inherited and default outputs (story 3).
5. Docs and the migration page.
6. Hand the merged commit sha to ziran-paper for the measurement of spec.md's last section.

## Risks

- `npx` with a check tool can still run a plugin that sends, and `npx tsc*` admits a longer
  command with that prefix. The row stays visible as possible, and the reason says the answer
  depends on arguments.
- A sending MCP tool with an opaque name stops supporting the shell. It was already not a sink.
  An override or a catalogue summary restores it.
- The weak fact keeps `supported_by`, so a reader sees a possible send fact that still names
  the companion. That is the price of keeping guard evidence intact, and the contract says so.
- A demoted row's `role_evidence` still shows the tool's `scope` proof while its `facts` show the
  weak one. The first describes the tool and the second the row; the contract says so.
- Spec 167's acceptance scenario 7 listed `Read, Bash, mcp__server__tool` as an evidenced row.
  This spec replaces that case and its `Bash(*)` twin; the migration page says so.
