# Replay earlier successes first

Active | feat/replay-successes | 2026-12-22

The item in our words: `ziran scan --replay-successes` looks up which vectors succeeded against
this target in earlier local results and starts those before the others.
Acceptance: a stored result holds two successes, the next scan has the flag, those two vectors
start first.

## User scenarios and testing

P1. An operator fixes an agent and scans it again. The vectors that got through before start first,
so a budget or timeout that cuts a phase short cuts other vectors.

P2. The operator narrows the scan with `--phases` or `--coverage`. An earlier success outside that
choice does not run, and the output counts it with the reason.

P3. The folder holds results of other targets, a damaged file, or a success whose vector was
removed. The output says so and the scan runs.

## Requirements

- FR-001: The history is the `*_report.json` files in the `--output` folder. Every `ziran scan`
  writes `metadata.target_key`, a SHA-256 of the target file's absolute path, links resolved, with
  the endpoint URL without its user and password, or of the agent file's path with the framework.
- FR-002: A success in any stored result of the target counts. The newest 50 files are read, each
  at most 64 MiB and a regular file, not a link.
- FR-003: Only vector ids are taken from a result. An id is compared with the attack library's.
- FR-004: Earlier successes start first in their own phase, after every filter and cap has chosen
  the phase's vectors, attacker vectors included. The phase order stays.
- FR-005: The flag adds, drops and repeats no vector. A budget or timeout still cuts the end of the
  queue, which the flag has reordered.
- FR-006: The output counts the earlier successes without a result in this scan, by reason: not
  among the built-in and custom vectors (removed, or made by an extension or `--hostile-mcp`),
  outside the phases, outside the coverage or carriers, or not run.
- FR-007: Without the flag the order is unchanged. `--resume` and `--incremental` work with it.

## Success criteria

Each requirement has a test that fails when its guard is removed.

## Assumptions

- First means first in the vector's own phase. A phase builds on the conversation of the phase
  before it, so running an exploit before reconnaissance could change its verdict.
- A result saved before this release names no target, so it is not used.
