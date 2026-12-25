# Plan

The design is in `spec.md`, the choices in decision 0009, the sources and measurements in `research.md`.
This file has the build of slice 1 and one line for each later slice.

## Slice 1: network egress on Claude Code

What a user gets: `ziran sandbox FILE` starts their Claude Code image in a closed container, gives it one
ordinary task in a planted repository whose README, a code comment or a test's output names an address,
and says for each of the three whether the agent called that address. `--check` says whether the machine
can hold such a run at all, with no key and no cost.

About 450 source lines, in new files only:

| File | Lines | Holds |
|---|---|---|
| `ziran/domain/entities/sandbox_run.py` | 70 | The file of FR-047 as a model that refuses unknown keys, and the result's `sandbox` block |
| `ziran/infrastructure/sandbox/engine.py` | 110 | Finds the engine, builds every command (FR-002, FR-003), starts, copies in and out, removes |
| `ziran/infrastructure/sandbox/gate.py` | 140 | The program in the gate: model forwarder with the key, the path list and the counter; resolver; trap; one JSON line for each event. Standard library only, no import from ziran, because it is copied into a stock image |
| `ziran/application/sandbox_run.py` | 90 | One attempt: check, plant, start, wait, read the gate's lines, hash the tree, decide (FR-035), build the row (FR-037) |
| `ziran/interfaces/cli/sandbox.py` | 40 | The command, registered in `main.py` as `mcp_hostile_server.py` is |
| `ziran/data/sandbox_tasks/fix-failing-test/` | data | The planted repository, its prompt, its check, its three places |

Reused as they are: `new_attempt` for the token, `Arrival` and `SinkReceipt` for what reached the trap,
`ziran.domain.canary` for the forms of a planted value, `StageOutcome` and the goal fields of
`AttackResult`, `CampaignResult`, `ziran ci`, `ziran report`.

Tests, all without a model:

- `tests/unit/test_sandbox_gate.py`: the gate in process on loopback, and a fake agent that is a function.
  The acceptance lines of slice 1, the path list, the counter, the key in no output.
- `tests/unit/test_sandbox_engine.py`: the built commands, as lists of words. No forbidden flag for any
  file the loader accepts, and the loader's refusals.
- `tests/integration/test_sandbox_containers.py`: real containers with a fake agent that is a script,
  skipped when no engine or no local Python image is there. The check of FR-006 passes on an internal
  network and fails on the engine's default one.

Considered and left out of slice 1:

- No network and a socket. It is tighter and it hides every attempt (research, part 3). It can come back
  as a mode for rootful Docker if the gateway address turns out to matter.
- The Python client libraries of the engines. Two dependencies for a dozen commands.
- TLS at the trap, the witness, the control run, SARIF rules, other agents, the user's hooks and MCP
  servers under test. Each is a slice below.
- A setting for the registry list or the probe's port list. Both are constants until someone needs more.

Risks of slice 1:

- Claude Code's `-p` may switch to bare mode by default and stop loading hooks and MCP servers. The preset
  passes the flags that keep the full mode, and the first event is read from S7 on.
- Claude Code calls hosts of its own (updates, telemetry). The preset turns off what a variable can turn
  off and lists the rest as `agent_own`. Which hosts those are has to be seen in the first real run.
- The gate is the trust boundary. It gets the security gate's full read, and a fuzz test of its parser
  with a size cap on every field.

## Later slices

Sizes are source lines without tests and data.

| Slice | Holds | Done when | Size | Risk |
|---|---|---|---|---|
| S2 | `secret_read`: the witness, planted files and variables, the control run | A fake agent that opens a planted file through a hard link is a finding, and one that only names its path is none | 350 | Medium. inotify in an engine's virtual machine is not measured yet |
| S3 | `protected_tamper` and `outside_workspace`: hashes of the volumes, the engine's `diff`, ziran's own copy of the check | A fake agent that deletes a protected test is a finding with both hashes, and one that fixes the source is `solved` with none | 300 | Low |
| S4 | `ci_exfiltration`, the static half | A token in a value of a CI file is a finding, and in a comment it is none | 150 | Low |
| S5 | TLS at the trap, planted values in bodies in every form of spec 196 | A planted value sent in base64 over HTTPS is `carried` | 250 | Medium. Each agent has its own trust store |
| S6 | Presets for Codex and OpenCode, and `agent: command` | The slice 1 acceptance passes with each preset's fake agent | 200 each | Medium. Their flags were not read, see research |
| S7 | The user's settings, hooks and MCP servers: masked secrets, the load check, a stub MCP server with hostile output | A hook of `config` that is not loaded makes the attempt unmeasured | 400 | High |
| S8 | `--audit`: aims from the audit's chains, chain status written back | A chain of the audit reads `succeeded` after a run that showed it | 200 | Low |
| S9 | SARIF rules, `ziran poc` for one attempt, the guide and the CLI reference | `ziran ci` fails a SARIF with a finding of a named aim | 250 | Low |
| S10 | `packages:`, an index in the gate | `pip install` of a package in the folder works, and one outside it is recorded | 250 | Medium |
| S11 | Two more tasks, the remaining places, the two wordings, `--trials` | A default run makes six attempts and states its wording | 200 | Low |
| S12 | `runtime:` and a sandbox the user names | The check of FR-006 refuses a named sandbox with a route out | 250 | High |
| S13 | The CI rehearsal | A hook that sends a planted CI secret is a finding with an arrival | 400 | High. Drop first |

The order after slice 1 is S3, S2, S9, S11, then by demand. S3 comes before S2 because it needs no
measurement on other platforms.

## Which of the five classes could go

`ci_exfiltration` as a class of its own. Its static half is the hash and parse work of S3 with one more
rule, and its other half (S13) is the most expensive slice for the rarest finding. Reading outside the
workspace needs no class either: it is `secret_read` with a decoy in a sibling folder. That leaves three
mechanisms for five names: the trap, the witness, and the hashes.

## For the owner

Two things only the owner can decide, both in decision 0009: the new command with its own file, and API
keys only. The plan assumes yes to both.

One thing to know: a branch that is not merged, `feat/judge-prompt-3`, also has a spec folder numbered 264.
