# Claude Code skills and agent hooks as routes

Active. Extends spec 181 and the session hand-off of #796, for #663.

In the builder's words: today the audit reads each skill alone and ignores agent hooks. It must
follow data that a skill or a checking agent moves in or out of the conversation that uses it,
without giving either side the tools of the other.

1. An inline skill shares its caller's context. Its instructions enter the conversation and its
   `allowed-tools` are pre-approved while it is active. They chain with the session's tools and
   are never added to the session, a subagent or another skill.
2. A skill with `context: fork` runs in an isolated worker of the type named in `agent`
   (`general-purpose` when absent). The worker has that type's tools. A pre-approval does not
   add a tool the type lacks. The result returns to the session, in the possible tier.
3. `agent` and preloaded `skills` names resolve to local files, plugin names with or without the
   `plugin:` prefix. A name the scan does not define gives an unresolved worker: possible, never
   evidenced, and the name is not printed.
4. An agent hook runs a checking agent when its event fires. The route is possible. The check has
   Read, Grep and Glob and an unknown remainder, never the session's list. Only events that hand
   the reason back to Claude have a return.
5. A deny wins: `disallowed-tools`, a settings deny of a tool, of `Skill`, of `Skill(name)`, or
   of every tool a hook matches removes the tool or the route. `*` in `disallowed-tools` denies
   every tool. An agent's own list that holds `*` is ignored, as spec 139 found Claude Code does,
   and it never cancels the skill's list.
6. Output names tools by their built-in or configured MCP name. It never prints a permission
   selector, a hook command, matcher or prompt.
7. An operator guard for an agent type binds each fork of that type. One for `<session>` binds the
   session and its inline skills. Neither reaches a sibling, another fork or a hook check.

## Acceptance

- Given a forked skill that reads files and a parent session allowed WebFetch, when `ziran audit`
  runs, then a possible chain crosses the fork's result path.
- Given the existing Claude Code audit fixtures, when `ziran audit` runs with the default tier,
  then findings and exit codes are unchanged.

## How this fails

- A pre-approval leaks into the session or a sibling and invents evidenced chains.
- A settings value, matcher or unresolved name reaches JSON, SARIF or text.
- Many skills or hook entries make the audit quadratic or hit the endpoint cap.

## Assumptions

- Whole-tool pre-approvals of an inline skill give evidenced chains, as subagents do (#796). A
  scoped one (`Bash(git status *)`) is named as its whole tool, so its chains stay possible.
- A preloaded skill cannot add to the subagent's own tools, so it adds no chain. An unresolved
  preload is a warning.
- Hooks attach to the session, or to the subagent that declares them. A settings hook that fires
  inside a subagent is not linked to that subagent.
- Files under `.claude/commands/` are not loaded, as before.
- `--baseline` leaves out the rows that cross to the session, as #796 does for subagents.

Semantics read on 2026-12-22: https://code.claude.com/docs/en/skills,
https://code.claude.com/docs/en/sub-agents, https://code.claude.com/docs/en/hooks and
https://code.claude.com/docs/en/plugins-reference.
