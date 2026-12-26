# The judge of an open shell counts votes, and three weak signs stop deciding

Status: Active

In our words: `ziran audit --judge-model` asks a model three times whether text from outside can reach an open shell. It raised a pair only when all three answers were a yes with a checked quote, so one answer in doubt hid what the other two said. Now two answers that are not a no are enough, and each finding shows how the three answers fell. A shell that a hook can stop is left out, because nobody has judged the hook. And two signs no longer make a finding by themselves, with or without a judge: an MCP server that stands beside a shell, and a web search as the way out. Those pairs stay on the list of possible ones. A user without the option still sends nothing.

## Acceptance

- Given no judge option, when `ziran audit` runs, then no request leaves the machine.
- Given a named judge, when two of the three answers about a pair are not a no, then the pair is a finding and the report shows how many answers were yes, unsure and no.
- Given a named judge, when fewer than two of the three answers are a yes or an unsure, then the pair stays possible.
- Given a shell with a PreToolUse hook that applies to it, when the judge runs, then the pair is not sent for a decision, stays possible, and the report says why.
- Given an open shell whose only network sign is an MCP server, or a pair whose only way out is a web search, when the audit runs, then the pair is reported as possible and not as a finding, and every other finding stays.

## Rules

- FR-001: A pair is confirmed when at least two of its three answers are votes. A vote is a yes, an unsure, or a yes whose quote is missing or not in the record (`line_missing`, `line_not_in_record`). A no, a refusal, a failed request and an unreadable reply are no votes. This replaces FR-008 of spec 260 for a confirmed pair. Any other pair keeps the state it had: `not_confirmed` with a no or an unsure, else the state of the missing answer.
- FR-002: The finding has `evidence.judge` with `model`, `asks`, the counts `yes`, `unsure` and `no`, and `lines`. A yes with a bad quote counts as a yes. `lines` holds checked quotes only and can be empty. The text report shows the same.
- FR-003: The answers in the `judge` block keep their form. A yes with a bad quote is still `unusable` with its cause.
- FR-004: A pair is not in the request when a guard of the kind `hook` matches its shell. The guards are those of the typed chain and the PreToolUse hooks in the frontmatter of the definition. The matcher is read as for every other guard. One of letters, digits, `_`, `-`, blanks, commas and `|` only is a name or a list of exact names, separated by `|` or `,` with blanks around them. An empty one and `*` stand for every tool. Any other is a regular expression, which is unanchored. ziran reads parts made of a name and `.*`, divided by `|`, alone or in one group. A `^` or `$` outside the group binds every part of it, and without a group only the part it stands at. A part that ziran cannot read stands for every tool. Source: "Matcher patterns" in the [hooks reference of Claude Code](https://code.claude.com/docs/en/hooks), read on 2026-12-26.
- FR-005: Such a pair has `state: not_asked`, `judge_decides: false` and `reason: shell_hook`. The text report counts each reason in its own line. With named commands only (spec 264) and a hook, the reason is that of spec 264.
- FR-006: No permission mode lifts FR-004, and it holds for skills. `Bash` and `PowerShell` each follow their own hooks. Hooks in the agent files of a plugin do not count, because Claude Code ignores them.
- FR-007: A definition with no other pair to decide is not sent. When all its open-shell pairs are over the limit of a request, they are listed as `not_asked` without a reason.
- FR-008: An `mcp__` tool is no network tool of a code tool beside it. The egress of that code tool is possible with the reason `runtime_arguments`. Every other support stays. A tool that is code by a `code`, `command` or `script` in its schema only, and whose own name, schema, description, annotation or row in the pattern table proves a way out, keeps that proof, beside an MCP tool and alone. A tool named as code has such a proof with an address in its schema only. A deny, a list of hosts and a supplier's claim of no network lower the way out as before.
- FR-009: The egress of `WebSearch` is possible with the reason `runtime_arguments`. Its source role stays, and so does an override of its roles.
- FR-010: FR-008 and FR-009 hold for typed chains in every command and framework. For the pairs of the pattern table, which need no option, only the proof of FR-008 changes a tier, and it can only raise one. A pair changes its tier and is never dropped.
- FR-011: No option, config key, default model or prompt is added, and each definition is asked about three times as before.
- FR-012: A definition keeps at most one hook for each shell, a matcher gives one guard for each name, and each shell is checked once for a definition.

## How this fails

1. A model answers "unsure" to everything. Every open shell that is asked about becomes a finding. The counts show it: `yes: 0, unsure: 3`.
2. A hook that only writes a log keeps a real problem from the judge. The pair is still listed as possible, with the reason.
3. An audit in CI failed because of an MCP server beside a shell and passes after the update. The changelog says so, and `--tier all` counts possible findings.

## Clarifications

- Do a hook that is off (`disableAllHooks`), one with `async` and one with an `if` hold the shell? Yes. ziran does not read these three, and the docs say so.
- Can a reader still apply the rule of spec 260? Yes, with the three answers of the pair in `judge.pairs`: each `answered` with a `yes`. The counts are not enough, because a yes with a bad quote is one of them.
- Is an unsure a yes? For the decision, because the question asks what the text rules out. The report keeps the two apart.
- How is a yes with a bad quote counted in the report? As a yes, with no line. A count that left it out would show a finding with one vote.
- Does a refusal beside two votes stop the finding? No. The two votes are enough, and the counts then add up to two.
- Does a hook in the frontmatter of an agent count? Yes, it applies to the shell of that agent. It is read for the judge only and does not show as a guard on a row.
- Does a web search beside an open shell still show that the shell has a network? Yes. Only its own role as a way out changes.
- Does an MCP tool that only fetches support a shell? No. An `mcp__` tool runs in its server, whatever its name.
- Does `WebSearch` with a role override stay a send? Yes. An override is a statement of the user.
- Do names of web searches in other frameworks change, such as `tavily_search`? No. Only the `WebSearch` tool is a send in the typed chains by a rule of its own.

## Assumptions

- A hook that applies to a shell is meant to check it. Many hooks that only write logs would overturn this.
- The agent files of a plugin have no working hooks. A change in Claude Code would overturn this.

Rollback: revert the pull request. Nothing is stored, and no format of a file changes.
