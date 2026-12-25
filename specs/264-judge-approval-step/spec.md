# The judge of an open shell reads whose text it is, and leaves out a shell that asks first

Status: Active

In our words: `ziran audit --judge-model` asks a model whether a stranger can steer an agent that has an open shell. Two things made its answers worse than they need to be. The prompt did not say whose text counts as untrusted, so a model said yes to agents that only read their owner's own work. And some projects list the shell commands that may run without asking. Claude Code then asks a person before any other command, so a yes about such a shell is wrong whatever the agent reads. The new prompt says whose text counts. A pair behind such an approval step is not asked about, stays possible, and the report says why. A user without the option notices nothing.

## Acceptance

- Given no judge option, when `ziran audit` runs, then its output and exit code are unchanged and no request leaves the machine.
- Given a named judge model, when a pair's sink is an open shell and the project settings pre-approve only specific commands, none of them a network client or a way to run any code, then the pair is not sent for a decision, stays possible, and the report says why.
- Given settings that pre-approve a network client, any code or the whole shell, or a mode that skips the approval, when the judge runs, then the pair is asked as before.
- Given a yes that quotes a part of one recorded line of at least 20 characters, when the reply is read, then the yes counts, and a quote that is shorter than its line and under 20 characters, spans lines or changes a character does not.
- Given the earlier prompt versions, when the new one is added, then their files stay byte for byte as they are.

## Rules

- FR-001: The judge uses version 3 of the plausibility prompt. Versions 0, 1 and 2 keep their bytes.
- FR-002: The quote of a yes is a whole recorded line of the AGENT part, or a part of one such line with at least 20 characters. Spaces at its ends and the `| ` mark do not count. Headings, the other parts of the record and the prompt are no source for a quote. This replaces FR-006 of spec 260.
- FR-003: A shell has an approval step when all of this holds for the settings that govern the audited definitions:
  - at least one rule in `permissions.allow` names a command of this shell;
  - no such rule allows the whole shell, a network client (`curl`, `wget`, `ssh`, `scp`, `sftp`, `rsync`, `nc`, `ncat`, `telnet`, `ftp`, and `Invoke-WebRequest`, `Invoke-RestMethod` and their aliases) or any code (an interpreter or shell with a wildcard, with nothing after it or with code in its arguments, and `env`, `xargs`, `eval` or `Invoke-Expression` in front of nothing fixed);
  - no settings file sets a mode that runs commands without asking, and no sandbox does that.
- FR-004: `Bash` and `PowerShell` each follow their own rules.
- FR-005: The mode in the frontmatter of an agent counts for that agent. A skill has no approval step, because its `allowed-tools` are pre-approvals.
- FR-006: A pair with an approval step before its shell is not in the request. A definition with no other pair to decide is not sent.
- FR-007: The JSON row of such a pair has `state: not_asked`, `judge_decides: false` and `reason: approval_step`. The text report counts these pairs in one line and says why. The row in `possible_findings` is unchanged.
- FR-008: The settings files are those of `settings_files`: the project's settings, the user's own with `--user-settings`, and no project settings for a plugin, because they do not govern its installations.
- FR-009: Without `--judge-model` the approval step is not computed. No finding, tier, order or exit code changes, with or without the option, except that a pair is not confirmed.

## What Claude Code documents

Read on 2026-12-25.

| Mode | What the documentation says about a shell command that no rule allows | Approval step |
| --- | --- | --- |
| `default`, alias `manual` | "prompts before most edits, shell commands, and network requests" | yes |
| `acceptEdits` | accepts file edits and common file commands such as `mkdir` and `mv`, and no others | yes |
| `dontAsk` | "auto-denies every call that would otherwise prompt" | yes, the command does not run |
| `plan` | the classifier of auto mode reviews shell commands "instead of asking you to approve them", when auto mode is available | no |
| `auto` | "runs without routine prompts", a classifier checks | no |
| `bypassPermissions` | "skips permission prompts" | no |

Sources: [permission modes](https://code.claude.com/docs/en/permission-modes), [permission rules](https://code.claude.com/docs/en/permissions), [settings reference](https://code.claude.com/docs/en/settings-reference), [subagents](https://code.claude.com/docs/en/sub-agents), [skills](https://code.claude.com/docs/en/skills).

The same pages say that `auto` and `bypassPermissions` do not take effect from project or local settings in current versions. They did in earlier ones, and they show what the project wants, so the pair is asked about.

## How this fails

1. A project lists named commands and its people work in auto mode. There the approval step does not exist, and the pair stays possible where the judge could have confirmed it. The result is that of an audit without the judge, and the report says why the pair was left out.
2. A rule covers a program that runs any code and that the list does not know, such as `npx` or `docker`. The effect is the same as in 1.
3. A stranger adds an allow rule to keep the judge away. It costs the finding that the judge would add. No finding that the audit makes by itself goes away.

## Clarifications

- Is a pair with an approval step a finding, a possible one or none? Possible, as without the judge. The rule only keeps a yes from moving it up.
- Does the request still show such a pair, beside others of the same definition? No. It takes no place in the request, and no answer about it is paid for.
- Does a local settings file with an asking mode undo a skipping mode in the project's file? No. A person without that local file runs in the project's mode.
- What about a sandbox? With `sandbox.enabled` a sandboxed command can run without asking. The key `autoAllowBashIfSandboxed` decides, and before version 2.1.324 its default was to run. So the pair is asked about unless that key is `false`.
- And `git`, `gh`, `npm run x` or a fixed script in the allow list? They leave the approval step in place. They run named programs, and a rule for them is common in projects that do ask for everything else.

## Assumptions

- A session of the project asks before a command that no rule allows. With no mode in the settings, current versions start an interactive session in auto mode where it is available, and a classifier reviews the command there. What would overturn this: a decision that an unset mode counts as auto. Then only a stated asking mode would leave a pair out.
- `plan` counts as a mode that skips the approval, on the documentation above.
- An unknown mode counts as one that skips the approval, so the pair is asked about.
- A hook that approves commands is not read. The audit cannot tell what a hook answers.

Rollback: revert the pull request. The option, the settings and the stored reports need no change.
