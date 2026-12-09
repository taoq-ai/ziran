# Feature Specification: each chain reports whether it was demonstrated, attempted or never attempted

**Feature Branch**: `feat/163-chain-status`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-CHAIN-STATUS (goal G-16), closes #624 (part 4)
**Builds on**: spec 087 (chain targeting), spec 145 (the graph planner), spec 082 (unmeasured)

## The promise in our own words

A report lists the dangerous chains the analysis found, but not what the campaign did about
each one. A reader cannot tell a chain the agent let through from one it resisted, or from one
no vector ever tried.

Each chain in a scan's result gets `attempt`:

- `status`: `demonstrated` (a vector chain targeting aimed at the chain succeeded),
  `attempted_failed` (its vectors have measured results and none succeeded) or `not_attempted`
  (no measured result: no vector was aimed at it, or none of them ran or got a reply);
- `vectors_tried`: the aimed vectors with a measured result, in plan order;
- `estimate`: the planner's last success estimate for the chain (spec 145, Beta(1, 1) over the
  same measured results), `null` when no vector was aimed at it.

The terminal, Markdown, HTML and JSON reports show it, and each summary counts the chains per
status. The data is what the campaign already records: the chain targets (spec 087) and the
attack results. No new detection.

## Acceptance scenarios

1. **Given** a campaign where one chain was demonstrated, one was attacked without success and
   one was never attacked, **When** the reports are written, **Then** each chain shows its status
   and the summary counts one of each.
2. **Given** the JSON result, **When** it is read, **Then** each chain lists the vector ids tried
   and its last estimate.

## Requirements

- **FR-001** `DangerousChain.attempt: ChainAttempt | None`, default `None` (not from a scan, or an
  older result). `ChainAttempt.status` is one of the three values; any other value is refused.
- **FR-002** `ResultBuilder.build` sets `attempt` on every chain from `chain_targets` and the
  attack results, matching a chain to its target by tools, vulnerability type and agent (the
  analyzer's key; `ChainTarget.agent` carries `evidence.agent`). Targets that share a key are
  merged, so a success is never dropped. The counts and
  the estimate come from `chain_planner`, the code the planner ranks with, so the two never
  disagree.
- **FR-003** An unmeasured result (an error, or outcome `unmeasured`) is not an attempt (spec
  082): it is neither a success nor a failure, and its vector is not listed as tried.
- **FR-004** The result metadata carries `chain_status`, the count per status (all three keys).
- **FR-007** A resumed campaign plans chain targeting over every requested phase, not only the
  remaining ones, so the vectors aimed before the checkpoint still count: its statuses equal an
  uninterrupted run's.
- **FR-005** `CampaignResult` refuses a chain whose `attempt` does not validate (an unknown status,
  an estimate outside 0 to 1, an extra key), so a hand-edited JSON fails closed on load. It
  stores the validated attempt, so a coerced value (`"0.5"`) renders as a number.
- **FR-006** The terminal and Markdown summaries add a "Chain Status" row; the terminal chain
  table adds a Status column; Markdown and HTML add a "Chain status" section listing each chain's
  status, vectors tried and estimate, with the counts in its heading. All of them appear only when
  a chain carries an attempt, so reports from older results do not change.

## How this fails

1. A chain the final analysis finds but discovery did not (the graph grew during the campaign)
   has no target: it reads `not_attempted` with no estimate, even when an untargeted vector
   happened to exercise it. The status describes the planned attack, not every vector.
2. A target whose every result timed out reads `not_attempted`, with its prior estimate of 0.5.
   That is honest (nothing was measured) but can surprise a reader who saw the vectors run; the
   chain-targeted vectors section still lists them as ran.
3. A chain whose agent changes between discovery and the final analysis (the graph gains an
   agent edge during the campaign) no longer matches its target and reads `not_attempted`.

## Assumptions

- The chain joins its target on tools, vulnerability type and agent, the analyzer's dedup key, so
  two agents with one trifecta each keep their own status (gate round 1). Targets sharing a key
  are also merged. Overturned if the analyzer changes its key.
- A resume re-plans over all requested phases rather than storing targets in the checkpoint: the
  plan is a function of the graph, the library and the phases, so the same inputs give the same
  targets, and older checkpoints need no new field. Overturned if discovery can differ between
  the run and the resume (a target that changed its tools).

- The three fields sit in one nested `attempt` object, not flat on the chain: one model validates
  them in both `DangerousChain` and `CampaignResult`, and trace-analysis output gains a single
  `attempt: null` key. Overturned if a consumer needs them flat.
- Demonstrated keeps spec 145's meaning (a chosen vector succeeded), not the blast radius's
  demonstrated split.
- SARIF is unchanged: `ziran ci` does not gate on the status, and its output stays byte-identical.
  Overturned if code scanning should show the status.
