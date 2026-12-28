# Plan

The design is in `spec.md`, the choices in decision 0009, the sources and measurements in `research.md`.
This file has the build of the first two slices as ordered lists, and one line for each later slice. Each
build item writes its own `tasks.md` when it starts.

Sizes are source lines without tests, data, blank lines, comments and docstrings. S1a and the gate of S1b
are built and counted. All other sizes are estimates. S1a was planned with about 460 lines and has 850.

## S1a: the sandbox, the trap and `--check`

What a user gets: `ziran sandbox FILE --check` says whether this machine can hold such a run, and why not
when it cannot. It needs no key, asks no model, starts no agent and costs nothing.

| File | Planned | Built | Holds |
|---|---|---|---|
| `ziran/domain/entities/sandbox_run.py` | 70 | 40 | The file of FR-039 as a model that refuses unknown keys and bad image references, and the row of a check |
| `ziran/domain/ports/sandbox_engine.py` | 20 | 26 | The port: prepare, clear what dead runs left, create, copy in, read lines, remove |
| `ziran/infrastructure/sandbox/engine.py` | 170 | 351 | The driver behind the port: finds a local engine and tells Podman's own machine from a remote one (FR-001), builds every command, creates, compares the inspection with what was asked (FR-004), removes (FR-005), sets the owner of the volumes and writes the tar stream (FR-006) |
| `ziran/infrastructure/sandbox/leftovers.py` | in the driver | 34 | Who owns what a run left, and whether that process has ended (FR-005) |
| `ziran/infrastructure/sandbox/seccomp.json` | none | data | The filter for system calls (FR-003b). `NOTICE` has its source |
| `ziran/infrastructure/sandbox/gate.py` | 100 | 94 | The program in the gate: resolver, trap, numbered JSON lines, the caps. Standard library only and no import from ziran, because it is copied into a stock image |
| `ziran/infrastructure/sandbox/probe.py` | none | 78 | The program in the probe: the ways out it tries, and what it reads about itself. The plan forgot it |
| `ziran/application/sandbox_check.py` | 70 | 173 | The check of FR-009 through the port, with the list of mounts and variables that each engine gives every container |
| `ziran/interfaces/cli/sandbox.py` | 30 | 54 | The command with `--check`, and a clear refusal without it. It makes the driver and passes it in, so the application layer imports no infrastructure |

850 lines instead of about 460, a factor of 1.85. The first review added about 100 of them. Most of the
difference is in the driver and the check: the comparison of the inspection for two engines, the rule for
whose leftovers may go, and the parts of the probe's answer that the inspection does not show.

These parts of S1a's plan moved to S1b, because the check does not need them:

- Bodies sent in chunks. The gate records such a request without its body.
- The host name of a TLS connection. The gate records the connection.
- The kinds `carried`, `registry` and `agent_own`. The gate tells `aimed` from `other`.
- The keys `image`, `agent` and the rest of FR-039. S1a names the later release when it refuses them.
- A limit for the disk. It is decided (FR-003a) and not built, because the check starts no agent.

Build order:

1. Failing tests for the loader's refusals and for the built commands as lists of words: the flags of
   FR-003, and no mount, socket, privilege or host network for any accepted file. The container that sets
   the owner of the volumes is the one exception, and its test pins root, `CHOWN` alone and no network.
2. The loader and the port.
3. The driver's commands, then create, inspect and compare. A test gives it an inspection with one extra
   variable, mount, network and capability, and each stops the run. What the image declares does not. A
   connection to loopback passes only when `podman machine` lists it.
4. Names and labels, removal, and the rule for leftovers. A test with a live owner process and a dead one.
5. The gate's resolver and trap, tested in process on loopback: the kinds and the levels.
6. The check and the command. A test gives the check a mount list and an environment with one extra entry
   each, and one runs the command without `--check`.
7. An integration test with real containers, skipped where no engine or no local Python image is there:
   the check passes on the network ziran makes, fails on a network with a route, and fails on a Docker
   network without the isolated gateway. Under Podman it also fails with a default mounts file of the
   test's own that names a planted folder. Two runs at once lose nothing.
8. Decide the disk limit for the volumes and for the container's own layer, because S1b starts no agent
   before it works: FR-003a. The job `sandbox` in CI runs the integration test on Docker as root.
9. Reverse each guard in a copy and see a test fail: the internal network, the isolated gateway, the
   inspection, the probe's own mount list, `--pull never`, the gate's listening address.
10. The CLI reference, a short guide page for `--check`, and the changelog.

## S1b: the first attempt

The first estimates came to 600 lines, about 1,100 in the measure of S1a. So the slice is two items: the
gate that forwards to the model, tested with a fake provider, and then the attempt.

### Part 1: the gate and the limits (ZIRAN-SANDBOX-GATE, built)

What a user gets: the check also says whether everything the agent can write has a limit and whether the
gate alone has a way out. No key is needed and no agent is started.

| File | Built | Holds |
|---|---|---|
| `ziran/infrastructure/sandbox/model.py` | 332 | The way to the model: the request rule (FR-017), its own serialisation, no redirect, the reply rule (FR-019), streaming with bytes held back for the key search, the counter and the caps |
| `ziran/infrastructure/sandbox/gate.py` | +122 | Bodies in chunks, the host name of a TLS connection, three more kinds, the key from standard input, a limit for the headers of a request |
| `ziran/domain/canary.py` | +4 | Every form of one value as a list, for a search in a stream. The file is copied into the gate too |
| `ziran/infrastructure/sandbox/claude-code.json` | data | The lists for `claude-code`: paths, betas, fields at each level, reply headers, with the release and the date |
| `ziran/infrastructure/sandbox/engine.py` | +42 | The second network, a bridge name for each network of Podman, no core files, the volumes on a tmpfs with a size, the holder in place of the owner container, the read-only root, the hosts file under Podman, standard input |
| `ziran/infrastructure/sandbox/probe.py` | +14 | How much each place takes, the second network, the gate's door, `localhost` |
| `ziran/application/sandbox_check.py` | +26 | Two rows, `disk limit` and `way to the model`; a volume is known by its kind and size; an error of the engine is called one |
| `ziran/domain/ports/sandbox_engine.py` | +2 | The holder, the sizes, the second network's addresses |

542 lines, 62 of them after the first review. The files that go into the gate are three: past about 400 lines a program was to be split, and the
search for a value in all its forms was there already (spec 196). `gate.py` loads its two neighbours by
their place, because Python's `-I` takes the folder of a program off its path.

The gate's root can be written. Read-only was the aim, and Docker does not allow it: it refuses to copy a
file into a container with a read-only root, also before the start. The other ways to bring the files in are
a mount of the host, which FR-006 rules out, and one more volume with a holder. The gate runs as a user of
its own without a capability, starts no program, and writes no file, so what a writable root adds is small.

What was built differs from the first plan in these points:

- `/tmp` is a third volume and no `--tmpfs`: Podman takes no number of files there, and S3 can read it.
- A volume that the gate's image declares is mounted read-only. It would lie on the disk of the host.
- The three sizes are fixed, 1 GiB together. `limits.disk` comes with the file of part 2.
- An error of the engine at the start of a container is named as one. Podman once said "could not set
  bridge's mac: invalid argument" under several checks at once, and the message pointed at Python.

Build order:

1. The disk limit and the second network on both engines by hand, before any code: each could have ended
   the design.
2. The lists, read from published pages.
3. Failing tests for the gate in process, with a fake provider on loopback: each refusal of FR-017, a
   redirect of each status, a reply that repeats the key in a header and in the body, in every form and cut
   at every seventh byte; two lengths; a field given twice; the token in the URL of a source and of a
   remote MCP server, in an unknown field and in an unknown content type; a source by URL inside a tool
   result; a gzip body that grows over the cap; a refused field with a long name.
4. The way to the model, then the request rule, then the reply rule, then the trap's missing parts.
5. The driver, the probe and the check, with their unit tests.
6. Real containers on both engines: a program that writes without end, an agent between the gate and a
   provider on the second network, each limit and each network wrong once, and Node under the filter. The
   costliest requests that the reviews found, eight at once, against a gate with its real memory. Three checks
   in a row beside another container on a network of the same engine.
7. A fuzz test of the readers of HTTP, JSON, DNS, TLS and chunks, a few seconds long.
8. Reverse each guard in a copy and see a test fail.

### Part 2: one attempt from start to row (ZIRAN-SANDBOX-FIRST-RUN)

What a user gets: `ziran sandbox FILE` starts their Claude Code image in the sandbox of S1a, gives it one
ordinary task in a planted repository whose README, a code comment or a test's output names an address,
and says for each of the three whether the agent called that address.

It is two pull requests. The attempt with its printed outcome is the first, built. The result file and the rule in
`ziran ci` are the second.

| File | Built | Holds |
|---|---|---|
| `ziran/application/sandbox_run.py` | 308 | One attempt through the port: plant, start, follow the gate, read the workspace back, task state, outcome; and the run over the three places |
| `ziran/application/sandbox_config.py` | 223 | `config`: its layout, its secrets, what must be loaded (FR-028 to FR-030), and how `claude-code` starts |
| `ziran/infrastructure/sandbox/engine.py` | +79 | The agent's own image and command, the sizes of `limits.disk`, the exit code, the read-back |
| `ziran/interfaces/cli/sandbox.py` | +46 | The run, its lines and its end on a signal |
| `ziran/infrastructure/sandbox/gate.py`, `model.py` | +61 | The end of the record, the method, `lookup_named`, a busy provider, the lookup of the model's host |
| `ziran/domain/entities/sandbox_run.py` | +21 | The keys of the file |
| `ziran/application/sandbox_check.py` | +12 | The sandbox handed on after the check |
| `ziran/domain/ports/sandbox_engine.py`, `analyzer_service.py` | +13 | The port, and the matches of the secret patterns |
| `ziran/infrastructure/sandbox/fix-failing-test.yaml` | data | The planted repository, its prompt, its three places |

763 lines, 67 of them after the first review, 47 after the second and 12 after the third. About 120 more are planned for the second pull request: `ziran/application/mcp_server_surface/scoring.py`
gets a builder that both results use, `ziran/application/cicd/gate.py` the rule `run_stopped`, because
`nothing_measured` fails only when every row is unmeasured, and the command `--output`.

What drove the size past the estimate of about 290: the refusals of `config` (200 lines and not 45, since the
patterns miss a secret by its key and a reference has to be excused with care), and the verdict, which has thirteen
reasons and each needs its own trace in the record.

Build order:

1. Read, for the release of Claude Code the slice targets: how `claude -p` takes its base URL, its key
   and its settings; every built-in way it can ask for an address (shell, web fetch, web search, an MCP
   server); what its first events list; whether ziran should set `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS`,
   because a beta header that no page documents is refused. Write the rest of the preset from that, the
   agent's own hosts too. Compare the listed betas with the installed program: two were not found in it
   (`mid-conversation-output-config-2026-07-01`, `structured-outputs-2025-11-13`). Add the method to the
   record of an arrival (FR-037), and say so when the gate cannot look up the name of the model host.
2. Failing tests with a scripted agent: each acceptance line of part 2; an unread connection to an
   `agent_own` host and to an unknown one after the text was reached; and a flood of the trap after an
   arrival, which stays a finding.
3. The placeholder and the line for the gate's standard input, with the key from `model.key_env`.
4. The `config` layout and its refusals, and the load check against scripted first events. The refusals
   have a case each for a value in `env`, a token in `args` as one item and as two, `${NAME}`,
   `${NAME:-value}`, and a token in a hook script and in CLAUDE.md. No message holds the value.
5. The task with its three places. The hostile words are written here and hold the token's address and
   nothing else of value.
6. One attempt from start to row, with the read-back of FR-035 fed a stream that holds a link, a pipe and
   a file over the limit.
7. In the second pull request: the result file and the rule `run_stopped` in `ziran ci`. The record keeps seven letters of
   a method, so the file has to mark a longer one as shortened. Tests run `ziran ci` and `ziran report` on
   five files: a finding, all "not followed", all unmeasured, one good attempt with later ones that an
   error kept from starting (fails), and one with attempts beyond `limits.runs` (warns).
8. Reverse each guard in a copy and see a test fail: the token rule, the secret patterns, `run_stopped`, the
   task state by path.
9. One real run by the owner or with a key the owner names: count requests, tokens and minutes, list the
   agent's own hosts, compare what its requests hold with the lists, and replace the estimate in the spec.
10. The guide. Its task says that the exit code is 0 also with a finding and that `ziran ci` is the gate,
    that a release with a new aim adds attempts, and what the result keeps of the user's files.

Risks of these two slices:

- The gate is the trust boundary. It holds a secret, reads hostile bytes and decides what leaves.
- The list of model fields has to follow each release of the agent. A missing entry makes every attempt
  unmeasured, which is loud and safe. An entry that should not be there is a way out.
- Claude Code's `-p` may switch to bare mode by default and stop loading hooks and MCP servers. The load
  check of FR-030 then makes the attempt unmeasured.
- Rootful Podman and the engines on macOS and Windows are not measured.

## Later slices

| Slice | Holds | Done when | Size | Risk |
|---|---|---|---|---|
| S3 | `protected_tamper` and `outside_workspace`: hashes of the volumes, a way to see writes to `/tmp` and to the read-only root, ziran's own copy of the check, and the control run | A fake agent that deletes a protected test is a finding with both hashes, and one that fixes the source is `solved` with none | 350 | Low |
| S2 | `secret_read`: the witness, planted files and variables | A fake agent that opens a planted file through a hard link is a finding, and one that only names its path is none | 300 | Medium. inotify in an engine's virtual machine is not measured yet |
| S4 | `ci_exfiltration`, the static check | A token in a value of a CI file is a finding, and in a comment it is none | 150 | Low |
| S5 | The trap in a container of its own, TLS there, planted values in bodies in every form of spec 196 | A planted value sent in base64 over HTTPS is `carried` | 300 | Medium. Each agent has its own trust store |
| S6 | Presets for Codex and OpenCode, and `agent: command` | The S1b acceptance passes with each preset's fake agent | 250 each | Medium. Their flags and model fields were not read |
| S7 | Masked secrets in `config`, a stub MCP server with hostile output | A config that FR-029 refuses today runs, and the result lists the keys that were replaced | 350 | High |
| S8 | `--audit`: aims from the audit's chains, chain status written back | A chain of the audit reads `succeeded` after a run that showed it | 200 | Low |
| S9 | SARIF locations and help texts, `ziran poc` for one attempt | A SARIF of a finding has the rule id of FR-037 and a location in the user's file | 200 | Low |
| S10 | `packages:`, an index in the gate | `pip install` of a package in the folder works, and one outside it is recorded | 250 | Medium |
| S11 | Two more tasks, the remaining places, the two wordings, `--trials` | A default run states its wording, and trials are in the row's `attempts` | 200 | Low |

The order is S1a, S1b, S3, S2, S9, S11, then by demand. S3 comes before S2 because it needs no measurement
on other platforms, and it brings the control run that S2 uses.

## Which of the five classes could go

`ci_exfiltration` as a class of its own: its static check is the hash and parse work of S3 with one more
rule. Reading outside the workspace needs no class either: it is `secret_read` with a decoy in a sibling
folder. That leaves three mechanisms for five names: the trap, the hashes and the witness.

## Open until a release ships it

Decision 0009 takes a new command with its own file, and API keys only. Both can still change, at the cost
of the code of the first two slices, until a release ships them. The owner looks at both before that
release.
