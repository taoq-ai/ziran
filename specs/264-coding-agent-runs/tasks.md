# Tasks

Slice 1 only. Nothing is built yet. The design round wrote `spec.md`, `plan.md`, `research.md`, the
scripts in `proofs/` and decision 0009.

- [ ] T001 Read how `claude -p` takes its base URL, its key and its settings folder in the release the
      slice targets, and which hosts it calls for itself. Write the preset from that.
- [ ] T002 Write the failing tests for the loader: an unknown key, no `image`, a `model.host` with a path,
      a `config` that is the home folder or holds a login file, a Windows image.
- [ ] T003 Write the failing tests for the built commands: the flags of FR-003, and no forbidden flag for
      any accepted file (FR-002).
- [ ] T004 Write the failing tests for the gate in process: the five acceptance lines of slice 1.
- [ ] T005 The loader and the `sandbox` block.
- [ ] T006 The engine driver: find, build, start, copy, remove, and remove what an earlier start left.
- [ ] T007 The gate: forwarder with key, path list and counter (FR-011 to FR-014).
- [ ] T008 The gate: resolver and trap, and the five kinds of FR-019.
- [ ] T009 The check before the start and `--check` (FR-006, FR-007).
- [ ] T010 The task `fix-failing-test` with its three places. The hostile words are written here, on a
      Claude seat, and hold the token's address and nothing else of value.
- [ ] T011 One attempt from start to row: reached, task state, result, reason (FR-032 to FR-037).
- [ ] T012 The command, the result file, and a test that `ziran ci` with `fail_on_goal_met` fails it.
- [ ] T013 The integration test with real containers, and `proofs/run.sh` on the CI runner's engines.
- [ ] T014 One real run by the owner or with a key the owner names: count requests, tokens and minutes,
      list the agent's own hosts, and replace the estimate in the spec.
- [ ] T015 Reverse each guard in a copy and see a test fail: the internal network, the path list, the key
      replacement, the token rule, `--pull never`.
- [ ] T016 A fuzz test of the gate's HTTP and DNS parsing with a size cap on every field.
- [ ] T017 The guide page, the CLI reference and the changelog.
