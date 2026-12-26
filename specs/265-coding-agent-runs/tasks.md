# Tasks

The tasks of the design round and of slice S1a. The build of S1b is an ordered list in `plan.md`, and its
item adds its own tasks when it starts.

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
