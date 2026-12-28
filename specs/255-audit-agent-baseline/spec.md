# Accept a combination of a Python agent in a baseline

Follows on specs 039 (the baseline) and 229 (combinations of Python agents).

In our words: since a critical combination of a Python agent ends the audit with 1, a team whose agent needs that combination cannot use the audit in CI. They can now record it in the baseline they may already have. From then on the audit is quiet about it, and it fails again when that agent can do something it could not do before.

## Acceptance

- Given an accepted combination in the baseline, when `ziran audit` runs on the unchanged agent, then the row is marked accepted and the exit code is 0.
- Given the same baseline, when a tool of that agent gains a new effect, then the audit exits 1 and names it.

## Rules

- FR-001: The same two options and the same file hold both kinds of agents. The key `python` is optional in version 1 and 2.
- FR-002: An agent is known by its file, relative to the scanned folder, and its name. Agents of one name in a file are compared in their order. A renamed or moved agent is new.
- FR-003: The file has the tools with their effects, what was not read, and the combinations with their severity. It has every agent, also one without a combination. A line number is left out, because it moves with the code above it. An unread expression in the list of tools counts each time, and so does a call in a tool that only its line identifies. So a second one is new, wherever the lines break.
- FR-004: A recorded combination is accepted unless its severity rose. A trifecta is compared by its type alone: an agent has one such row, and the order of the tools picks the ones it names.
- FR-005: A gained tool with an effect (`BL001`), effect (`BL005`) or gap (`BL006`) is a row as severe as the agent's worst combination. A new combination and those of a new agent keep their own row, which says that it is not in the baseline.
- FR-006: Only what fails without a baseline can fail with one. So an agent without a combination gets no such row.
- FR-007: What is gone is a narrowing, as in spec 039. An agent of a file that can no longer be read is not called removed: the row about the file says that it was not read.
- FR-008: A limit that cut the analysis fails the audit with a baseline too.
- FR-009: A file without `python` accepts nothing of a Python agent, and a warning says how to record.
- FR-010: Names are masked, cut and escaped before they are written. A path outside the folder is never written. A broken file gives a one-line error without its values.
- FR-011: Accepted rows are marked in text, listed under `baseline.accepted` in JSON and left out of SARIF. That is what happens to an accepted Claude Code chain in SARIF and in `findings`.

## How this fails

- An unchanged agent fails after an unrelated edit, so teams stop using the baseline. The tests move the code, reorder the tools and change other agents. A sweep records and checks every source of the spec 229 tests.
- A new effect hides behind something accepted: a second tool of the same name, a part that is not read, a second agent of the same name. Each has a test.
- Someone accepts a critical row without seeing it. `--write-baseline` prints each accepted row, whatever `--severity` says.

## Assumptions

- A new tool without an effect and without a gap passes. The audit knows nothing bad about it.
- When an agent gains an effect and has lost its combination, it passes, as it does without a baseline.
- JSON gets a key of its own for accepted rows, so a program that counts `findings` stays right.

## Limits

- What stands behind a recorded gap can change without a row. The gap itself stays in every report.
- The audit looks at ten tools of an agent that do the same. With more of them, a new order can give other combinations, which then fail.
- A new release can read more or know more patterns, so an unchanged agent can fail after an upgrade.
