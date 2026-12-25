# The judge of an open shell reads whose text it is, and leaves out a shell with named commands only

Status: Active

In our words: `ziran audit --judge-model` asks a model whether a stranger can steer an agent that has an open shell. Two things made its answers worse than they need to be. The prompt did not say whose text counts as untrusted, so a model said yes to agents that only read their owner's own work. And some projects list the shell commands that may run unchecked. For any other command Claude Code asks a person, lets its classifier decide or refuses, so that shell is not open in the way the question assumes. The new prompt says whose text counts. ziran does not raise a pair with such a shell on a judge's yes: the pair is not asked about, stays possible, and the report says why. A user without the option notices nothing.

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
- FR-003: The settings pre-approve only named commands of a shell when all of this holds for the settings that govern the audited definitions:
  - at least one rule in `permissions.allow` names a command of this shell, and none allows the whole shell;
  - every such rule plainly names what may run (FR-010);
  - no mode and no sandbox runs commands unchecked;
  - ziran can read every settings file that exists. A file behind a link and a file that ziran cannot parse can allow anything.
- FR-004: `Bash` and `PowerShell` each follow their own rules.
- FR-005: `bypassPermissions` and a mode that ziran does not know lift the rule, in any settings file or in the frontmatter of the agent. A mode that is no text counts as unknown, and its value is never rendered. No mode, `default`, `manual`, `acceptEdits`, `plan`, `dontAsk` and `auto` keep it. A skill is always asked about, because its `allowed-tools` run unchecked.
- FR-006: A pair of such a shell is not in the request. A definition with no other pair to decide is not sent.
- FR-007: The JSON row of such a pair has `state: not_asked`, `judge_decides: false` and `reason: unlisted_commands_checked`. The text report counts these pairs in one line and says why. The row in `possible_findings` is unchanged.
- FR-008: The settings files are those of `settings_files`: the project's settings, the user's own with `--user-settings`, and no project settings for a plugin, because they do not govern its installations.
- FR-009: Without `--judge-model` the allow rules are not read for this. No finding, tier, order or exit code changes, with or without the option, except that a pair is not confirmed.
- FR-010: Each command of an allow rule is read by itself. It plainly names what may run unless one of these holds. Without a wildcard, a program that is no network client and is only asked for its version or help text is named too.
  - The program is a wildcard or a variable, or a wildcard can finish the name of a program below.
  - A network client is any word of the command: `curl`, `wget`, `ssh`, `scp`, `sftp`, `rsync`, `nc`, `ncat`, `telnet`, `ftp`, and `Invoke-WebRequest`, `Invoke-RestMethod` and their aliases.
  - An interpreter or a shell is any word and its script or module does not follow directly, as it does in `python x.py *`, `python -m pytest *`, `deno run x.ts` and `pwsh -File x.ps1`. Any other option before the script lifts the rule. When no wildcard follows, any plain word counts as the script, such as `bun test`.
  - A launcher such as `env`, `sudo`, `timeout`, `xargs`, `npx`, `npm exec` or `uv run` has a wildcard behind it, and no program follows directly or after one number. Or nothing but options follows it, as in `sudo -s`. An interpreter that follows is read by its own rule, so `uv run python x.py *` names a command.
  - `find`, `awk`, and `run` or `exec` of `docker`, `podman`, `direnv`, `devbox` and `mise` have a wildcard behind them, because what follows is no program.
  - `git` is not followed directly by a subcommand that works on the local repository, such as `log`, `diff`, `status`, `add` or `commit`. `rebase` and `grep` do not count, because `--exec` and `-O` run a program.
  - `gh` is not `gh status` or a group followed by `view`, `list`, `status`, `diff` or `checks`. `gh api` never is.

## What Claude Code documents

Read on 2026-12-25.

| Mode | What the documentation says about a shell command that no rule allows | What happens to it |
| --- | --- | --- |
| `default`, alias `manual` | "prompts before most edits, shell commands, and network requests" | a person decides |
| `acceptEdits` | accepts "common filesystem commands such as `mkdir`, `touch`, `mv`, and `cp`" in the working directory, and still prompts for "all other Bash commands" | a person decides |
| `plan` | with auto mode available and `useAutoModeDuringPlan` on, which is the default, the classifier reviews shell commands "instead of asking you to approve them". Otherwise they prompt. In a terminal session with bypass permissions available they "can run with neither the classifier nor a prompt" | the classifier or a person decides, or nobody in a session that was started with bypass permissions available |
| `auto` | "a background classifier checks that they align with your request" | the classifier decides |
| `dontAsk` | "auto-denies every call that would otherwise prompt", though a mod that the user installed "can still approve some of those calls" | refused |
| `bypassPermissions` | "skips permission prompts", except for the actions that no mode approves by itself | it runs |
| none set | the built-in default applies, `auto` or `default` | as in that mode |

Sources: [permission modes](https://code.claude.com/docs/en/permission-modes), [permission rules](https://code.claude.com/docs/en/permissions), [settings reference](https://code.claude.com/docs/en/settings-reference), [subagents](https://code.claude.com/docs/en/sub-agents), [skills](https://code.claude.com/docs/en/skills).

In every mode a built-in set of read-only commands, such as `ls` and `cat`, can run without any of this. The bypass that `plan` mentions comes from the user or a launch flag. ziran sees it in the user's own settings with `--user-settings`, and not when it is a flag.

The pages say that `bypassPermissions` in a project's settings has no effect in current versions. It lifts the rule anyway, because older versions honoured it.

## How this fails

1. The classifier lets a command through that sends data out. The pair is still listed as possible, as it is without the judge, but no yes raises it. The docs say that this is no proof of safety.
2. A rule covers a program that sends data or runs any code and that ziran does not know. It reads as a named command, and the effect is the same as in 1.
3. A stranger adds an allow rule to keep the judge away. It costs the finding that the judge would add. No finding that the audit makes by itself goes away.

## Clarifications

- Is a pair that is left out a finding, a possible one or none? Possible, as without the judge. The rule only keeps a yes from raising it.
- Does the request still show such a pair, beside others of the same definition? No. It takes no place in the request, and no answer about it is paid for.
- Does a local settings file with another mode undo `bypassPermissions` in the project's file? No. A person without that local file runs in the project's mode.
- What about a sandbox? With `sandbox.enabled` a sandboxed command can run unchecked. The key `autoAllowBashIfSandboxed` decides, and before version 2.1.324 its default was to run. So the pair is asked about unless that key is `false`.
- Which rules name a command? `npm run *`, `make *`, `npx jest *`, `docker ps *`, a local `git` subcommand, a reading `gh` command or a fixed script. They name a program, or run what the project itself defines. `npm *` does not, because it covers `npm exec`.
- Why is `git push` no named command, also without a wildcard? It sends data. `git fetch` and `git config` can choose or change the remote, and `gh api` or `gh pr comment` post text.
- What if ziran has a doubt about a rule? The pair is asked about, as without this rule. So `sudo -u x make *` and `python -u x.py *` lift the rule although they name a command.

## Assumptions

- A check by the classifier is reason enough not to raise a pair on a judge's yes, and not enough to drop it. Evidence that the classifier often lets such commands through would overturn this.
- An unknown mode counts as one without a check, so the pair is asked about.
- A hook that approves commands is not read. The audit cannot tell what a hook answers.

## Limits

- ziran knows common programs only. Any other program reads as a named command, also when it can send data or run any code, such as `aws *` or `go run *`.
- ziran does not look at what a named command does by itself: `make *`, `npm install *` or a module that takes code, such as `python -m timeit *`.
- The user's own settings count only with `--user-settings`.

Rollback: revert the pull request. The option, the settings and the stored reports need no change.
