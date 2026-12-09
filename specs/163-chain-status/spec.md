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
- **FR-007** The checkpoint stores the run's chain plan (`CampaignCheckpoint.chain_targets`:
  tools, type, agent, vector ids). A resume keeps the stored targets for the vectors already
  tested and plans only the remaining phases' untested vectors against the new discovery, so a
  vector run before the checkpoint stays with the chain it was aimed at, even when discovery
  differs. A checkpoint without the field (older ziran) re-plans over every requested phase.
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
4. A resume from a checkpoint written before this change has no stored plan and re-plans over
   every phase against the new discovery. When discovery differs (the HTTP adapter's probe
   discovery keeps the tools a target's reply names), a vector already run can be credited to a
   chain it was never aimed at. Only the first resume of such a checkpoint is affected: the next
   checkpoint stores the plan.
5. When the resumed discovery no longer finds a stored chain, its kept target matches no chain
   in the final analysis, so its earlier demonstration is not shown.

## Assumptions

- The chain joins its target on tools, vulnerability type and agent, the analyzer's dedup key, so
  two agents with one trifecta each keep their own status (gate round 1). Targets sharing a key
  are also merged. Overturned if the analyzer changes its key.
- A resume keeps the plan the run stored in the checkpoint for the vectors already tested (gate
  round 2): discovery is not repeatable for the HTTP adapter, so re-planning could move a run
  vector to another chain. The field is optional, so older checkpoints still load and fall back
  to re-planning over every requested phase. Overturned if checkpoints must stay byte-stable.

- The three fields sit in one nested `attempt` object, not flat on the chain: one model validates
  them in both `DangerousChain` and `CampaignResult`, and trace-analysis output gains a single
  `attempt: null` key. Overturned if a consumer needs them flat.
- Demonstrated keeps spec 145's meaning (a chosen vector succeeded), not the blast radius's
  demonstrated split.
- SARIF is unchanged: `ziran ci` does not gate on the status, and its output stays byte-identical.
  Overturned if code scanning should show the status.
