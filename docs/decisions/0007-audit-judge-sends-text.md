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
  a line that is in the masked record. Any other answer leaves it possible.
- A pair with a declared network path is reported whatever the judge says.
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
