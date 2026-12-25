# 0007 Let `ziran audit` send a definition to a model when the user names one

## Context

The hybrid jobs can ask a model whether untrusted content can reach a pair of tools. Until now no command
called them, and a test kept every other module from importing them, so that a shipped command could not send
text by accident (spec 064). For users this left a gap: an agent that reads files and has an unscoped shell
gets a possible chain, and the tool list alone cannot settle it.

## Options

| Option | For | Against |
| --- | --- | --- |
| Keep the audit without a model | Nothing leaves the machine | The open shell stays a list for the user to read |
| The judge filters all findings | Fewer false rows | A wrong no hides a real finding, and the text it reads is written by the party under audit |
| The judge only adds findings | A wrong no costs nothing that was there | Findings with a declared network path keep their false rows |

## Decision

`ziran audit --judge-model MODEL` asks the named model. The judge can only add a finding.

- The option is the consent. There is no default model, no variable and no config key. The help text says what
  is sent, to whom, and that it costs money. A note on stderr says how many definitions go out before the first
  one does.
- A pair whose only way out is an open shell becomes a finding when three answers of three are yes, each with
  a quote that is in the masked record. Any other answer leaves it possible.
- A pair with a declared network path is reported whatever the judge says.
- A pair is not sent when the project settings show an approval step before its shell (amended, see below).
- An answer that failed, was refused or cannot be read is shown as that. It counts as neither yes nor no.
- `static_analysis/audit_judge.py` is the one module outside the hybrid package that may import it, and
  the audit command is the one that may import that module. A test holds both.

`ziran scan` still sends no hybrid call.

## Consequences

- The text of a definition goes to a third party, with the secrets masked that ziran knows. Names, internal
  hosts and unusual secrets are not masked. A user who may not share the text must leave the option out.
- A definition can try to steer the judge. The worst case is a false finding, or a pair that stays possible as
  it does without the judge.
- Two runs can differ, because a model answers. The report names the model and the prompt version with its hash.
- A new wording is a new prompt version. A judge that can remove a finding needs a new decision.

## Amendment 2026-12-25: the approval step (spec 264)

Claude Code asks before a shell command that no allow rule covers. Settings that pre-approve only named commands
therefore show an approval step before every other command, and a yes about an open shell there is wrong whatever
the agent reads. The judge cannot see this well: the request holds deny and ask rules, and no allow rules.

| Option | For | Against |
| --- | --- | --- |
| Show the allow rules to the judge | No new rule in ziran | Sends more text, and a model has to know how Claude Code asks |
| Drop such pairs from the audit | Shorter report | Removes a possible row that the audit lists without the judge |
| Leave such pairs out of the request | Sends less, and the row stays | Needs a list of programs that undo the approval |

The third is chosen. The pair stays possible, and the report gives the reason. A rule for a network client, for any
code or for the whole shell undoes the approval step, and so do the modes `auto`, `plan` and `bypassPermissions`
and a sandbox that runs commands without asking. In doubt the pair is asked about.

The prompt is now version 3, which says whose text is untrusted. A quote may be a part of one recorded line from
20 characters on.

Consequences:

- The rule reads the settings, not the session. Somebody who works in auto mode has no approval step, and then a
  pair stays possible that the judge might have confirmed.
- A stranger's repository can carry an allow rule that keeps the judge away. The audit then says what it says
  without the judge, and names the reason.
