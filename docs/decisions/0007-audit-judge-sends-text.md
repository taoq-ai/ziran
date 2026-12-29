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
- A pair whose only way out is an open shell becomes a finding when two answers of three are not a no (amended,
  see the second amendment). At first it took three times yes, each with a quote that is in the masked record.
- A pair with a declared network path is reported whatever the judge says.
- A pair is not sent when the project settings pre-approve only named commands of its shell, or when a hook can
  stop a call of its shell (amended, see below).
- An answer that failed, was refused or cannot be read is shown as that. It counts as neither yes nor no. A yes
  whose quote is not in the record is shown as unusable and counts as a yes since the second amendment.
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

## Amendment 2026-12-25: a shell with named commands only (spec 264)

The allow rules of the settings say which shell commands Claude Code runs without a check. For any other command
it asks a person, lets its classifier decide or refuses, depending on the mode. Its built-in read-only commands
need none of these. So when the settings pre-approve only named commands, the shell is not open in the way that
the question to the judge assumes. The request does not show this: it holds deny and ask rules, and no allow rules.

| Option | For | Against |
| --- | --- | --- |
| Show the allow rules to the judge | No new rule in ziran | Sends more text, and a model has to know how Claude Code checks commands |
| Drop such pairs from the audit | Shorter report | Removes a possible row that the audit lists without the judge |
| Leave such pairs out of the request | Sends less, and the row stays | Needs a list of known programs and of their forms that name a command |

The third is chosen. ziran does not raise such a pair on a judge's yes. The pair stays possible, and the report gives
the reason. For a program that ziran knows, only the forms in the table of the
[CLI reference](../reference/cli.md#a-model-for-the-open-shell) count as a named command, and any other form is asked
about. The table holds the forms that count and not those that do not, because a list of every way to run code is
never complete. Network clients have no such form. `git` has only those that work on the local repository, and `gh`
only those that read.

The pair is also asked about with a rule for the whole shell, `bypassPermissions`, a mode that ziran does not know, a
sandbox that runs commands unchecked, and a settings file that ziran cannot read.

The prompt is now version 3, which says whose text is untrusted. A quote may be a part of one recorded line from
20 characters on.

Consequences:

- A program that ziran does not know reads as a named command, also when it can send data or run any code. Such a
  rule keeps the pair from the judge. It costs the finding that a yes would add.
- ziran does not look at what a named command does by itself. This includes its own options, which can name another
  host or folder or pass code, as with `npm run x --prefix ../y` or `gh pr view <url>`.
- That a command is not pre-approved is no proof of safety. The classifier can let it through, and a person can too.
  That is why the pair is still listed.
- The rule reads the settings, not the session. A session that somebody starts without checks looks the same.
- A stranger's repository can carry an allow rule that keeps the judge away. The audit then says what it says
  without the judge, and names the reason.

## Amendment 2026-12-26: two votes of three, hooks, and what counts as a network (spec 268)

The question to the judge is whether text from outside can reach the shell. With "unsure" the model says that the
definition does not rule that out. The first rule read it as a no, and it also dropped a pair when one of three
answers differed or copied its quote badly.

| Option | For | Against |
| --- | --- | --- |
| Keep three times yes with a quote | Each finding has a quoted line | One answer in doubt hides a pair that the other two confirm |
| Two times yes with a quote | Each finding has a quoted line | "Unsure" still reads as a no, and so does a bad copy of a line |
| Two answers that are not a no | Follows the question that is asked | More false findings, and some without a quoted line |

The third is chosen. An answer that is a yes, an unsure or a yes with a quote that is not in the record is a vote. A
no, a refusal, a failed request and a reply that cannot be read are none. Every finding shows how many answers were
yes, unsure and no, so that a reader can see how strong it is.

A pair is also left out of the request when a `PreToolUse` hook applies to its shell. The hook can stop the call, and
ziran does not judge its script. The pair stays possible with its own reason.

Two signs no longer count as a declared network path, with or without a judge:

- An MCP server beside an open shell. The server has its own way to the network, which says nothing about that of
  the shell. The pair is possible, and a judge can be asked about it. The same holds for a code tool of another
  framework, such as `python_repl`, `code_interpreter`, `terminal` or `execute_command`, and for a tool that is code
  only because it takes a `code`, `command` or `script`. No judge can be asked about the pairs of a scan or a trace.
  A tool that sends by its own name, schema or description keeps its finding, also when it takes such an argument.
- `WebSearch` as the way out. A query can carry data, but the tool sends it to a search provider only. The pair is
  possible, and no judge is asked about it.

Consequences:

- A finding of the judge is weaker than before when its answers are mixed. A gate that needs the old rule reads the
  answers of the pair in `judge.pairs` and takes it only when all three have `state: answered` and `answer: yes`.
  The counts in `evidence.judge` cannot show this, because a yes with a bad quote counts as a yes there.
- A yes without a valid quote can be a reading that the model made up. It takes a second vote to raise the pair.
- A hook that only writes a log, or one of a stranger's repository, keeps the pair from the judge. The audit then says
  what it says without the judge, and names the reason.
- Typed chains have fewer findings and more possible rows, for every framework. An audit that failed for one of
  these pairs alone can pass now. No row is lost.
- A tool that sends by itself and takes a `code`, `command` or `script` is a finding also with no web tool beside it,
  where it was possible before. This holds without typed chains too, for the pairs of the pattern table.
