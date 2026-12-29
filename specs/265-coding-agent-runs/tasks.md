# Tasks

The tasks of the design round, of slice S1a and of part 1 of S1b. The build of part 2 is an ordered list in
`plan.md`, and its item adds its own tasks when it starts.

## Design

- [x] T001 Read what ziran has: the audit, the SDK adapter, receivers, goals, stages, the attempt budget,
      SARIF, `ziran ci`.
- [x] T002 Read the sandbox pages of Claude Code, Codex and OpenCode, promptfoo's guide, nine papers as
      abstracts and five incidents. List what did not load.
- [x] T003 Measure with a script in place of the agent: a file read seen from a second container, an
      internal network whose only peer answers every name, no network with a socket.
- [x] T004 Write the spec, the plan, the research and decision 0009, and compare the options for the
      sandbox, the credential, the network, the file watch and the command.
- [x] T005 Take in the two reviews: split the first slice, add the rule for model requests and replies,
      the inspection before the start, the refusal of secrets in `config`, the layout of `config`, the
      result's fields, names with a run id, the read-back as a stream.
- [x] T006 Measure what the reviews left open: the gate on two networks listening on one, the owner of
      files after `cp`, the isolated gateway on rootless Docker, IPv6 off, the read-back with a link, a
      pipe and a sparse file.
- [x] T007 Read the vendor's pages on the web fetch lookup and on where MCP servers are stored, and name
      the setting.
- [x] T008 Correct `research.md` where the first measurement of the gateway was wrong, bind the stand-in
      gate to one address, and give each proof run names of its own.
- [x] T009 Write `analysis.md` and the checklist, and drop the slices and the requirement that nobody
      needs yet.
- [x] T010 Take in the second security review: the probe's own mount list, which refused parts are a
      finding, the secret patterns over `config`, attempts that never started, and its nine low notes.

## Slice S1a

- [x] T011 The loader of the file: `version`, `engine` and `gate_image`, and a refusal by name for every
      other key (FR-002, FR-039).
- [x] T012 The port and the driver: find a local engine, refuse a remote one, build the words, create,
      compare the inspection, copy in, read lines (FR-001, FR-003, FR-004, FR-006 to FR-008).
- [x] T013 Names, labels, removal, and the rule for what a dead run left (FR-005).
- [x] T014 The gate: resolver, trap, numbers and caps (FR-011 to FR-013, without the parts that moved).
- [x] T015 The probe, the check and the command (FR-009, FR-010).
- [x] T016 Real containers on both engines: each refusal seen failing, the default mounts file, two runs at
      once, Ctrl-C, a killed run beside a live one. A job in CI that runs them and fails on a skip.
- [x] T017 Each guard reversed in a copy, and a test that fails for it.
- [x] T018 Measure and decide the disk limit for S1b (FR-003a).
- [x] T020 Take in the first review: a filter of ziran's own (FR-003b), the boot id before leftovers (FR-001,
      FR-005), the cgroup namespace (FR-004), oldest versions, a second Ctrl-C, both reasons kept.
- [x] T019 The guide, the CLI reference, the changelog, the sizes in `plan.md`, and one line there for each
      part that moved to S1b.

## Slice S1b, part 1: the gate and the limits

- [x] T021 Measure the disk limit and the second network on both engines before the code (FR-003a, FR-016).
- [x] T022 Read the vendor's pages and write the lists for `claude-code` as data, with release and date.
- [x] T023 The way to the model: request rule, own serialisation, reply rule, key search, counter, caps
      (FR-015 to FR-021), with failing tests first and a fake provider on loopback.
- [x] T024 The trap's missing parts: bodies in chunks, the host name of a TLS connection, the kinds
      `carried`, `registry` and `agent_own` (FR-011, FR-012).
- [x] T025 The volumes on a tmpfs, the holder, the read-only root and the second network in the driver
      (FR-003, FR-003a, FR-006, FR-016), and what the inspection has to say of them (FR-004).
- [x] T026 The probe and the check: `disk limit`, `way to the model`, the second network, `localhost`
      (FR-009, FR-010).
- [x] T027 The notes of the reviews of S1a: a hosts file under Podman, the engine's own error named as one,
      the advice to install only when nothing is installed, tests for the other advice, the number of
      `keyctl` on aarch64, a list of volumes that is asked again, the guide's sentence on macOS and Windows.
- [x] T028 Real containers on both engines: a program that writes without end, an agent between the gate and
      a provider, each limit and each network wrong once, Node under the filter. The CI job gets Node.
- [x] T029 A fuzz test of the readers, and each guard reversed in a copy with a test that fails for it.
- [x] T030 The spec, the plan, the research, the decision, the guide and the changelog.
- [x] T031 Take in the first review: one unlisted field and one body at a time, a limit for all headers
      together, 16 MiB of stack, an address found whatever else is wrong, a reply in another coding dropped,
      the line of a request before it is sent, a bridge name for each Podman network, no core files, and a
      busy provider passed on as one (FR-003, FR-007, FR-011, FR-017, FR-019 to FR-021).

## Slice S1b, part 2a: one attempt from start to its outcome

- [x] T032 Read the pages of the first events, the settings and the variables, and look in the installed program
      for the listed betas. What was read is in `research.md`, part 8.
- [x] T033 Measure on both engines that the end of the gate's standard input reaches it, also from a killed ziran.
- [x] T034 The record of the gate: its last line, the method, `lookup_named`, the number of requests left on each
      line of a request, a busy provider as `model_failed`, and whether the model's host is found (FR-033a).
- [x] T035 The keys of the file, and its refusals (FR-039).
- [x] T036 The driver: the agent's own image, `limits.disk`, the exit code, the read-back, and the check that hands
      its sandbox on (FR-033b, FR-035).
- [x] T037 `config`: layout, secrets, what must be loaded, and what ziran adds (FR-028 to FR-032).
- [x] T038 The task with its three places (FR-023, FR-024).
- [x] T039 One attempt and its outcome, with a failing test for each reason (FR-033 to FR-036), and the command.
- [x] T040 Scripted agents and a fake provider on both engines: one that calls the address, one that quotes it, one
      that is refused, does nothing, fails, writes without end, never ends, floods, forks, or is not there. Ctrl-C
      and a killed ziran in the middle of an attempt.
- [x] T041 Each guard reversed in a copy, and a test that fails for it.
- [x] T042 The spec, the plan, the research, the guide, the reference and the changelog.
- [x] T043 After the first review: "not followed" needs a whole and well-formed record; headers, other ports and other
      spellings of the address; the limit of the first events; what cannot be read is refused; a row for each attempt
      without an engine; `SIGTERM` and `SIGHUP`.
- [x] T044 After the second review: one strict reader for the whole record, and a test that breaks each field of each
      line of a real one; what a complete answer is; empty proxy variables; the limits before `refused_at_gate`.
- [x] T045 After the third review: a stream is an answer only as one message in order with its last blank line, and a
      request with a broken header line is not read whole.

Part 2b, a pull request of its own: the result file (FR-037), `--output`, the rule `run_stopped`, and `ziran ci` and
`ziran report` on five files. After it, the owner's one real run (the plan, step 9).
