# The judge of an open shell reads whose text it is, and leaves out a shell whose unlisted commands are checked

Status: Active

In our words: `ziran audit --judge-model` asks a model whether a stranger can steer an agent that has an open shell. Two things made its answers worse than they need to be. The prompt did not say whose text counts as untrusted, so a model said yes to agents that only read their owner's own work. And some projects list the shell commands that may run unchecked. A person or Claude Code's classifier then checks any other command first, so that shell is not open in the way the question assumes. The new prompt says whose text counts. ziran does not raise a pair with such a shell on a judge's yes: the pair is not asked about, stays possible, and the report says why. A user without the option notices nothing.

## Acceptance

- Given no judge option, when `ziran audit` runs, then its output and exit code are unchanged and no request leaves the machine.
- Given a named judge model, when a pair's sink is an open shell and the project settings pre-approve only specific commands, none of them a network client or a way to run any code, then the pair is not sent for a decision, stays possible, and the report says why.
- Given settings that pre-approve a network client, any code or the whole shell, or a mode that skips the approval, when the judge runs, then the pair is asked as before.
- Given a yes that quotes a part of one recorded line of at least 20 characters, when the reply is read, then the yes counts, and a quote that is shorter than its line and under 20 characters, spans lines or changes a character does not.
- Given the earlier prompt versions, when the new one is added, then their files stay byte for byte as they are.

"A mode that skips the approval" means a mode in which nobody and nothing checks an unlisted command (FR-005).

## Rules

- FR-001: The judge uses version 3 of the plausibility prompt. Versions 0, 1 and 2 keep their bytes.
- FR-002: The quote of a yes is a whole recorded line of the AGENT part, or a part of one such line with at least 20 characters. Spaces at its ends and the `| ` mark do not count. Headings, the other parts of the record and the prompt are no source for a quote. This replaces FR-006 of spec 260.
- FR-003: The unlisted commands of a shell are checked when all of this holds for the settings that govern the audited definitions:
  - at least one rule in `permissions.allow` names a command of this shell;
  - no such rule allows the whole shell, starts with a wildcard, or allows a network client: `curl`, `wget`, `ssh`, `scp`, `sftp`, `rsync`, `nc`, `ncat`, `telnet`, `ftp`, and `Invoke-WebRequest`, `Invoke-RestMethod` and their aliases;
  - no such rule allows any code: an interpreter or shell with a wildcard, with nothing after it or with code in its arguments, or a runner with only a wildcard after it, such as `npx *`, `docker run *`, `uv run *`, `sudo *`, `timeout *`, `awk *`, `find *`, `env *`, `xargs *` or `eval *`;
  - no mode and no sandbox runs commands unchecked.
- FR-004: `Bash` and `PowerShell` each follow their own rules.
- FR-005: `bypassPermissions` and a mode that ziran does not know lift the rule, in any settings file or in the frontmatter of the agent. No mode, `default`, `manual`, `acceptEdits`, `plan`, `dontAsk` and `auto` keep it. A skill is always asked about, because its `allowed-tools` run unchecked.
- FR-006: A pair whose shell has its unlisted commands checked is not in the request. A definition with no other pair to decide is not sent.
- FR-007: The JSON row of such a pair has `state: not_asked`, `judge_decides: false` and `reason: unlisted_commands_checked`. The text report counts these pairs in one line and says why. The row in `possible_findings` is unchanged.
- FR-008: The settings files are those of `settings_files`: the project's settings, the user's own with `--user-settings`, and no project settings for a plugin, because they do not govern its installations.
- FR-009: Without `--judge-model` the allow rules are not read for this. No finding, tier, order or exit code changes, with or without the option, except that a pair is not confirmed.

## What Claude Code documents

Read on 2026-12-25.

| Mode | What the documentation says about a shell command that no rule allows | Who checks it |
| --- | --- | --- |
| `default`, alias `manual` | "prompts before most edits, shell commands, and network requests" | a person |
| `acceptEdits` | accepts file edits and common file commands such as `mkdir` and `mv`, and no others | a person |
| `plan` | the classifier reviews shell commands "instead of asking you to approve them" when auto mode is available, and otherwise they prompt | the classifier or a person |
| `auto` | "a background classifier checks that they align with your request" | the classifier |
| `dontAsk` | "auto-denies every call that would otherwise prompt" | denied |
| `bypassPermissions` | "skips permission prompts" | nobody |
| none set | the built-in default applies, `auto` or `default` | the classifier or a person |

Sources: [permission modes](https://code.claude.com/docs/en/permission-modes), [permission rules](https://code.claude.com/docs/en/permissions), [settings reference](https://code.claude.com/docs/en/settings-reference), [subagents](https://code.claude.com/docs/en/sub-agents), [skills](https://code.claude.com/docs/en/skills).

In every mode a built-in set of read-only commands, such as `ls` and `cat`, can run without this check.

The pages say that `bypassPermissions` in a project's settings has no effect in current versions. It lifts the rule anyway, because older versions honoured it.

## How this fails

1. The classifier lets a command through that sends data out. The pair is still listed as possible, as it is without the judge, but no yes raises it. The docs say that a check is no proof of safety.
2. A rule covers a program that runs any code and that ziran does not know. The effect is the same as in 1.
3. A stranger adds an allow rule to keep the judge away. It costs the finding that the judge would add. No finding that the audit makes by itself goes away.

## Clarifications

- Is a pair that is left out a finding, a possible one or none? Possible, as without the judge. The rule only keeps a yes from raising it.
- Does the request still show such a pair, beside others of the same definition? No. It takes no place in the request, and no answer about it is paid for.
- Does a local settings file with another mode undo `bypassPermissions` in the project's file? No. A person without that local file runs in the project's mode.
- What about a sandbox? With `sandbox.enabled` a sandboxed command can run unchecked. The key `autoAllowBashIfSandboxed` decides, and before version 2.1.324 its default was to run. So the pair is asked about unless that key is `false`.
- Which rules keep the check in place? `git`, `gh`, `npm run *`, `make *`, `npx jest *`, `docker ps` or a fixed script. They name a program, or run what the project itself defines.

## Assumptions

- A check by the classifier is reason enough not to raise a pair on a judge's yes, and not enough to drop it. Evidence that the classifier often lets such commands through would overturn this.
- An unknown mode counts as one without a check, so the pair is asked about.
- A hook that approves commands is not read. The audit cannot tell what a hook answers.

Rollback: revert the pull request. The option, the settings and the stored reports need no change.
