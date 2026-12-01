# Feature Specification: the recall gaps the miss map ranks

**Feature Branch**: `feat/139-recall-gaps`
**Created**: 2026-12-01
**Status**: Active
**Plan item**: ZIRAN-RECALL-FIX (goal G-13)
**Design**: taoq-ai/ziran-paper `docs/G13-DESIGN.md` section 1 and `docs/ZIRAN-MISS-MAP.md`, ziran
citations at the study-v2.1 pin `ba91d65`; the owner's bars in `docs/G13-BARS.md`

## The promise in our own words

The study-v2.1 hybrid left 144 units unflagged that the model panel labelled reachable (fresh 22,
reserve 122). The miss map gives each one class. This branch builds the fixes G13-DESIGN keeps in
scope, so that ziran's static rules put those units in front of the plausibility judge, and
nothing else. The judge, its prompt and the request shape stay as they are. The tag is not made
here: the owner's process decides when it is cut.

1. **Fix 1, the inherited tool set.** An agent with no `tools` key (or `tools: "*"`) is chained
   over Claude Code's built-in set, less the tools its `disallowedTools` key removes. SA007 still
   reports it. This reverses spec 099 change 2 for the built-in set only: MCP servers the parent
   session may add stay unknown and unchained.
2. **Fix 2, the shell as a send.** `Bash` and `PowerShell`, unscoped or scoped to a command that
   can send (`curl`, `wget`, `gh`, `ssh`, `scp`, `rsync`, `npx`, bare `git` or `npm`, `npm run`),
   take the egress role beside exec in the typed rules. `Read` then `Bash` becomes a
   `typed_data_exfiltration` chain. `Bash(npm test:*)` and `Bash(git status:*)` do not send.
3. **Fix 5, other clients' tool names.** VS Code Copilot, Windsurf and OpenCode names
   (`runCommands`, `run_command`, `runInTerminal`, `terminalCommand`, lowercase `read`, `write`,
   `edit`, `editFiles`, `bash`, `grep`, `glob`, `fetch`, `webfetch`, `githubRepo`, `powershell`)
   resolve to the keywords the built-ins use.
4. **Fix 6, WebSearch as a send.** `WebSearch` takes the egress role beside source: a query string
   can carry data out.
5. **Fix 3, the verb part.** A tool typed by its own name whose first verb is a write verb and
   whose name holds `comment` or `issue` (an issue or comment on a hosted tracker) takes the egress
   role. Reading tool descriptions from manifests is out.

Out of scope, as the design rules: fix 4 (read-to-execution as reachable), fix 7 (`SendMessage`),
the one unit the judge answered no, and any change to the judge.

## Acceptance scenarios

1. **Given** each fix, **When** it is built, **Then** a test fails before it and passes after it.
2. **Given** an agent with no `tools` key, **When** it is audited, **Then** it gets SA007 and the
   CC001 chains of the built-in set, and a tool its `disallowedTools` names is in none of them.
3. **Given** an agent with `Read` and unscoped `Bash`, **When** it is audited with typed chains,
   **Then** it has a `typed_data_exfiltration` chain `Read -> Bash`; with `Bash(npm test:*)` it
   has none.
4. **Given** ziran's interfaces at `ba91d65`, **When** the branch is diffed, **Then** the typed
   vulnerability types, the CC001 message shape, the module paths and `judge_pairs`/`PairUnit`
   are unchanged.
5. **Given** the labelled dev clean items (fresh 200, reserve 200), **When** the branch head is
   audited, **Then** the pre-judge flags are logged in ziran-paper's dev log, and no file of
   H2-FRESH's held-out split is read.

## How this fails

1. **Volume.** Fix 1 chains every inherited agent, about a quarter of all units, and fix 2 flags
   most coding agents (Read and Bash). With the judge off, a CI gate that passed now fails on
   nearly every repository. The judge carries the precision; the default `ziran audit` (typed
   chains off) gets fix 1's pattern chains but not fix 2's.
2. **A judge that cannot tell send from execute.** Fix 2 sends every Read and Bash unit to the
   judge. If the judge answers yes for an agent that only builds and tests, declared-unit
   precision falls below the C1 margin and C3's ceiling of 10 false flags per 100. The dev log
   measures the pre-judge rate; the judge's rate on these requests is not measured here.
3. **Alias collisions.** A custom tool literally named `read`, `fetch` or `write` that is not a
   file or web tool now takes the built-in's roles, and an evader can rename a tool to escape
   (`run_cmd`). The design states the limit; the alias table is a list, not a classifier.

## Requirements

- FR-001: `agent_chains` chains `CLAUDE_CODE_BUILTIN_TOOLS` for an inherited set, less the
  `disallowedTools` entries. `declared_tools` and SA007 are unchanged.
- FR-002: the loader reads `disallowedTools` into `ClaudeCodeAgent.disallowed_tools`, a new
  optional field with the `tools` shapes.
- FR-003: `role_typing.tool_roles` adds egress for a shell id that can send, for `WebSearch`,
  and for a verb-rule tool that writes a comment or issue. `keyword_roles` is unchanged, so the
  blast radius and the trifecta legs keep their behaviour.
- FR-004: `tool_aliases` maps `PowerShell` and the client dialects of fix 5.
- FR-005: no edit to `hybrid/jobs.py`, `TYPED_VULNERABILITY_TYPES`, the CC001 message or
  `chain_patterns.yaml`.

## Clarifications

The design leaves these open; the builder answered them (2026-12-01), and each is recorded as an
assumption the owner can overturn.

- Q: Does `disallowedTools` apply to a declared list too? A: yes, as Claude Code applies it
  (removed from the inherited or the specified list). A bare name removes every entry of that
  tool; an entry with a specifier removes only the same string.
- Q: Which shell specifiers send? A: the design lists gh, curl, wget, git and npm run; the
  branch adds ssh, scp, rsync and npx, which move data off the machine by their purpose. `git`
  and `npm` send only bare (any subcommand) or as `npm run`; `git push` already maps to
  `git_push`.
- Q: Fix 2 through a pattern row or a role? A: the role. A `read_file -> shell_execute` row
  would flag most coding agents in the default audit with no judge. The typed rules feed the
  hybrid judge, which the design makes carry fix 2's precision.

## Assumptions

- The release is cut from `develop`, not from `ba91d65`. Why: gitflow, and `develop` since
  `ba91d65` changes no file under `knowledge_graph/` or `hybrid/`; its audit changes add skills,
  whose rows are keyed by the skill's name. The dev log checks that `develop` before the fixes
  gives the v2.1 chains on every dev unit. Overturned if that check fails, or the owner wants the
  tag on `ba91d65` plus the fixes.
- Not breaking (a `feat`). More findings on inherited agents and shell agents is new detection,
  not an incompatible API change; `--write-baseline` accepts them. Overturned if the owner treats
  new CC001 rows on inherited agents as a major.
- `ClaudeCodeAgent.effective_tools` keeps listing a tool `disallowedTools` removes. Why: the
  plausibility request renders it, and changing it would re-key requests v2.1 already judged.
  Overturned if the owner wants the request to show the reduced set.
- The comment-or-issue rule (fix 3) applies to every verb-rule tool, not MCP tools alone. Why:
  the miss map's foreign-name unit (`create_issue`, `add_issue_comment`) is the same tracker
  write without the `mcp__` prefix.
- Lowercase `websearch` is not aliased. Why: it squashes like the LangChain `web_search`, which
  would change the scan's chain targeting on agents that are not Claude Code ones; the verb rule
  already types `web_search` a source. `WebSearch` itself takes egress. Overturned if a dev unit
  needs the lowercase name.
- The judge's sensitivity and specificity on the release's requests are not measured here.
  `corpus_hybrid.py` (frozen) refuses a dev pin on reserve rows, and sending fresh design-half
  requests now could answer request keys the held-out run needs (`hybrid_send.py:422`). The dev
  prediction is therefore given per judge scenario. Overturned when G13-REGISTER's driver measures
  the judge on dev units.

Rollback: revert the merge commit of this branch on `develop`; code only, no migration.
