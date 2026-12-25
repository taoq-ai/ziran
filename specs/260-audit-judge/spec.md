# A judge for the open shell in `ziran audit`

Status: Active

In our words: many agents can read things and also have a shell with no limits. The shell could send out what the agent read, but the tool list alone does not show that anybody else can steer the agent. So the audit lists the pair as possible and the user is left with it. With `--judge-model` the user can have a model read the definition and answer. If it says yes three times, and each time quotes the line that shows the outside content, the pair becomes a finding. In every other case it stays where it was. Nobody who leaves the option out notices anything.

## Acceptance

- Given no judge option, when `ziran audit` runs, then its output and exit code are unchanged and no request leaves the machine.
- Given a named judge model, when an agent's only send path is an open shell, then the pair becomes a finding only if every asked answer is yes and each quoted line is found in the masked record, and otherwise stays listed as possible.
- Given a named judge model, when a finding has a declared network path, then it is reported whatever the judge says.
- Given the JSON report, when a judge ran, then it names the model id, the prompt version and each pair's answers, and a failed or unreadable answer is shown as such and never counted as a no or a yes.
- Given the first run with a judge, when text would leave the machine, then the user has asked for it with the option and the help text says what is sent.

## Rules

- FR-001: `--judge-model MODEL` is the only way to turn the judge on. No variable, config file or default names a model. A blank name exits 2.
- FR-002: The option adds typed chains. Like those, it is refused with `--baseline` and `--write-baseline`.
- FR-003: The judge is asked about each Claude Code agent and skill with a pair that its answers can decide (FR-004), one request a definition, three times. No other definition is sent, and neither is one whose deciding pairs are all over the limit of one request. Pairs between two agents, pairs of a session and pairs of Python agents are not asked about.
- FR-004: The answers decide a pair when it is a `typed_data_exfiltration` pair of the possible tier, its sink is a shell with no scope (`Bash`, `Bash(*)`, `PowerShell`, another client's shell name) and no guard confines that shell. No other row moves.
- FR-005: The strict prompt is version 2 of the plausibility prompt. Version 1 keeps its bytes and its job.
- FR-006: A yes needs a whole line of the AGENT part of the record that was sent. Spaces at its ends and the `| ` mark may differ, nothing else. A yes without one is unusable.
- FR-007: An answer is `answered`, `refused`, `failed` or `unusable`. Only an answered one holds a yes, no or unsure.
- FR-008: Three usable yes answers confirm a pair. One no or unsure means not confirmed. Without either, the pair takes the state of the missing answer.
- FR-009: The request is masked before it goes out, and each string of a guard before it is written as JSON. It holds the name, description, tools and instructions of the definition, the guards that apply to its tools, the roles and the pairs. It leaves out where the definition and the settings files lie. A path that stands in the definition or in a rule is sent, and the docs say so. The labels of the hybrid jobs do not reach the provider.
- FR-010: A failed answer is shown with the error class and the status of the provider, also after retries. The provider's message is left out, because it can hold a part of the key.
- FR-011: When every request failed, the audit exits 2, unless it exits 1 for its findings. This is the rule of spec 221.
- FR-012: The key and the address of the provider come from the environment, never from a `.env` file, because the audited folder could supply one. With `--format json` only the report goes to stdout.

## How this fails

1. A definition is written by a stranger and tells the judge what to answer. A false no leaves the pair on the list of possible ones. A false yes adds a finding. Neither removes one.
2. The model copies the line badly, or wraps its reply in other text. The answer is then unusable and the count shows it, so a model that never quotes well looks broken and not clean.
3. The key is wrong. Every pair stays possible and an audit in CI would pass. FR-011 stops that.

## Clarifications

- Which pairs are sent? All typed pairs of a definition that has at least one pair the answers decide. A definition with no such pair stays on the machine: its answers would cost money and change nothing.
- Does a web or MCP tool beside the shell count as a declared network path? Yes, as it does today. The judge changes no rule on which pairs exist or in which tier they start.
- Can the judge overrule a list of allowed hosts? No. Such a shell is not open, so FR-004 leaves it out.

## Assumptions

- An answer can span many pairs, so 8,192 output tokens are allowed. A model that allows fewer refuses the request, which shows as failed. Many such models would overturn this.
- Three answers at temperature 0 differ enough to be worth asking. Equal answers in practice would overturn this.
- A line of the definition that names a tool can be quoted. The prompt says that tools alone show no outside content, and ziran does not check that part.

Rollback: revert the pull request. The option is new and nothing is stored.
