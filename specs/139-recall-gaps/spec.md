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
nothing else. The judge, its prompt and the request shape stay as they are, but the request text
and key change for every unit whose asked pairs or asked tools' roles change, which is most units
the study-v2.1 hybrid sent (see Consumers; the dev log counts them). Dynamic goal judging, the
trifecta legs and the blast radius do not change. The tag is not made
here: the owner's process decides when it is cut.

1. **Fix 1, the inherited tool set.** An agent with no `tools` key (or `tools: "*"`) is chained
   over Claude Code's built-in set, less the tools its `disallowedTools` key removes. SA007 still
   reports it. This reverses spec 099 change 2 for the built-in set only: MCP servers the parent
   session may add stay unknown and unchained. A deny list holding `*` is ignored (Assumptions).
   A deny list ZIRAN cannot read the way Claude Code does is ignored with a CC000 row at its
   line, and the agent is still audited over its whole set: failing closed, since a misread deny
   list hides chains.
2. **Fix 2, the shell as a send.** `Bash` and `PowerShell`, unscoped or scoped to a command that
   can send (`curl`, `wget`, `gh`, `ssh`, `scp`, `rsync`, `npx`, bare `git` or `npm`, `npm run`),
   take the egress role beside exec in the typed chains (`chain_roles`). `Read` then `Bash` becomes a
   `typed_data_exfiltration` chain. `Bash(npm test:*)` and `Bash(git status:*)` do not send.
   Spec 167 (#640) narrowed this fix: an unscoped shell is a send only beside a web or MCP tool; a shell scoped to a send command always is.
3. **Fix 5, other clients' tool names.** VS Code Copilot, Windsurf and OpenCode exact names
   (`runCommands`, `run_command`, `runInTerminal`, `terminalCommand`, `bash`, `grep`, `glob`,
   `fetch`, `webfetch`, `githubRepo`) add the built-in's roles to their own in the typed chains.
   Lowercase `read`, `write`, `edit` and `editFiles` already have the built-in's roles by their
   names and are not listed. `canonical_tool_name` maps none of them, nor `PowerShell`, so pattern
   matching, the capability job, the goal judge, the trifecta legs and the blast radius see the id
   as at `2334c1a`. In the typed chains a shell (`Bash`, `PowerShell`, a client shell name, with or
   without a rule) is exec and keeps its own roles, so a read rule such as
   `PowerShell(Get-Content:*)` stays a source as at `2334c1a`.
4. **Fix 6, WebSearch as a send.** `WebSearch` takes the egress role beside source: a query string
   can carry data out.
5. **Fix 3, the verb part.** A tool typed by its own name whose first verb publishes content
   (create, add, write, save, update, edit, submit; post, reply and publish are egress words
   already) and whose name holds
   `issue`, `issues`, `comment` or `comments` takes the egress role. Deleting or closing one sends
   nothing, and a comment on a pending review is not published. Reading tool descriptions from
   manifests is out.

Fixes 3 and 5 act only where the capability job returns no usable roles: a caller's role override
(the capability job's reply in the hybrid) replaces the name rules and `chain_roles` alike.

Out of scope, as the design rules: fix 4 (read-to-execution as reachable), fix 7 (`SendMessage`),
the one unit the judge answered no, and any change to the judge.

## Acceptance scenarios

1. **Given** each fix, **When** it is built, **Then** a test fails before it and passes after it.
2. **Given** an agent with no `tools` key, **When** it is audited, **Then** it gets SA007 and the
   CC001 chains of the built-in set, and a tool its `disallowedTools` names is in none of them.
3. **Given** an agent with `Read` and unscoped `Bash`, **When** it is audited with typed chains,
   **Then** it has a `typed_data_exfiltration` chain `Read -> Bash`; with `Bash(npm test:*)` it
   has none. Superseded by spec 167: an unscoped `Bash` gives `typed_untrusted_execution` only unless the
   agent also has a web or MCP tool, and `Bash(curl:*)` gives the `typed_data_exfiltration` chain.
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
   measures the pre-judge rate and, on 210 dev requests, the judge's rate.
3. **Alias collisions and evasion.** A custom tool literally named `grep`, `fetch` or `bash`
   that is not a search, web or shell tool gains the built-in's roles (it keeps its own). An evader can
   rename a tool (`run_cmd`) or wrap a send (`Bash(sudo curl:*)`, `Bash(/usr/bin/curl:*)`,
   `PowerShell(Invoke-WebRequest:*)`) to escape. The alias and command tables are lists, not a
   classifier.

## Requirements

- FR-001: `agent_chains` chains `CLAUDE_CODE_BUILTIN_TOOLS` for an inherited set, less the
  `disallowedTools` entries. `declared_tools` and SA007 are unchanged.
- FR-002: the loader reads `disallowedTools` into `ClaudeCodeAgent.disallowed_tools`, a new
  optional field with the `tools` shapes; any other shape is ignored with an issue at the key's
  line.
- FR-003: a new `role_typing.chain_roles` is `tool_roles` plus fixes 2, 3, 5 and 6; the typed
  chains of `chain_analyzer` call it in place of `tool_roles`. `tool_roles` and `keyword_roles`
  are unchanged.
- FR-004: `tool_aliases` holds `CLIENT_ALIASES` and `shell_command` for fixes 5 and 2;
  `canonical_tool_name` is unchanged.
- FR-005: no edit to `hybrid/jobs.py`, `TYPED_VULNERABILITY_TYPES`, the CC001 message or
  `chain_patterns.yaml`.

## Consumers

From `git grep -n "tool_roles\|keyword_roles\|canonical_tool_name" -- ziran` at the head:

| Consumer | Reads | Behaviour after this branch |
| --- | --- | --- |
| `knowledge_graph/chain_analyzer.py` typed chains | `chain_roles` (was `tool_roles`) | Fixes 2, 3, 5, 6 add typed pairs; an override still wins |
| `knowledge_graph/chain_analyzer.py` overrides | `tool_roles(t, r)` | Unchanged |
| `goals/judge.py:64` `_is_sink` (`canary_egress` with no `tools`) | `tool_roles` | Unchanged (base-vs-head test) |
| `knowledge_graph/blast_radius.py`, `trifecta.py` | `keyword_roles`, `canonical_tool_name` | Unchanged; `PowerShell(curl:*)` keeps its egress leg (test) |
| `hybrid/jobs.py:346` capability band (`canonical_tool_name(t) == t`) | `canonical_tool_name` | Unchanged |
| `hybrid/jobs.py` plausibility request, ROLES lines | chain evidence roles | Every asked tool's ROLES line comes from `chain_roles`. A unit re-keys when an asked pair is added or an asked tool's roles change: `Bash: exec` becomes `Bash: egress, exec`, and the same for PowerShell, WebSearch, client names and issue or comment tools, even where the pairs stay the same. The dev log counts the v2.1-sent units that re-key. Spec 167 narrowed fix 2: an unscoped shell's line is `exec` again (`Bash: exec`) unless the agent has a web or MCP tool, and a shell scoped to a send command reads `egress, exec` |
| `knowledge_graph/tool_aliases` users (trace analysis, pattern matching) | `canonical_tool_name` | Unchanged |

## Clarifications

The design leaves these open; the builder answered them (2026-12-01), and each is recorded as an
assumption the owner can overturn.

- Q: Does `disallowedTools` apply to a declared list too? A: yes, as Claude Code applies it
  (removed from the inherited or the specified list). A bare name removes every entry of that
  tool; an entry with a specifier removes only the same string. Claude Code removes the whole
  tool for an entry with a specifier, so ZIRAN keeps chains there (an over-report, fail safe).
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
- Client names are exact and add roles, never replace them. Why: a squashed alias stripped roles
  from `write_json`, `edit_json` and `fetch` (gate findings). Lowercase `websearch` is not listed.
  Overturned if a dev unit needs another spelling.
- A malformed `disallowedTools` gives a CC000 row, which is high: an agent with no other finding
  can now fail an audit gate it passed when the key was ignored. Why: the key cannot be read, and
  a silent skip would hide it. Overturned if the owner wants a lower-severity row.
- `*` anywhere in `tools` (`tools: Read, *`) is still a declared list, as before (gate note);
  Claude Code treats it as inherited. Out of scope here.
- Claude Code ignores a deny list that holds `*`. Source: its own functions `pan` and `xot` in
  the 2.1.326 binary (`if (n.includes("*")) return;`), read by the security gate and run in node.
  Overturned if a live Claude Code session removes tools under such a list; ZIRAN then
  over-reports (an agent with `disallowedTools: "*"` gets all 31 built-in rows).
- The deny list fails closed. ZIRAN reads it only when every entry, after the comma-and-space
  split, is a plain name, a balanced `Name(spec)` with no other bracket, or `*`, and no other
  separator appears. Over-reports where Claude Code removes a tool ZIRAN keeps, measured on the
  gate's 49 values (10 of them): an entry with a specifier (`Bash(*)`, `WebFetch()`,
  `WebFetch(*)`, `Bash(x) , WebFetch` keeps Bash); a list with a non-string (`[5, "WebFetch"]`);
  and values ZIRAN ignores whole where Claude Code removes some (a zero-width space or U+001F
  before `*`, a leading U+FEFF, nested brackets, a stray `)`). A test runs every value and checks
  ZIRAN never removes a tool Claude Code keeps.
- The typed chains and LT001 disagree on purpose: `Read` with `Bash` or `WebSearch` is a typed
  exfiltration chain, while the trifecta's egress leg keeps the word rules. Moving the legs to
  `chain_roles` would flag nearly every coding agent in the default audit.
- The judge's sensitivity and specificity are measured on the release's 210 flagged dev requests
  by a ziran-paper driver that calls `judge_pairs` directly (masked as the hybrid masks) and keeps
  its outcomes outside any run folder, since the frozen `corpus_hybrid.py` refuses a dev pin on
  reserve rows. Figures in ziran-paper `docs/G13-DEV-LOG.md`.
- `develop` since `ba91d65` reads a `SKILL.md` file as a skill (spec 125): two of the 736 B5
  precision units are such files and have no agent row at the release. The dev items have none.

Migration: `docs/migration/recall-gaps.md` (new BL003 rows for inherited agents on upgrade).

Rollback: revert the merge commit of this branch on `develop`; code only, no data migration.
