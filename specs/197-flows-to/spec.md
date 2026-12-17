# Feature Specification: flows_to edges from observed tool calls

**Feature Branch**: `feat/flows-to`
**Created**: 2026-12-16
**Status**: Draft
**Input**: plan item ZIRAN-FLOWS-TO (goal G-16), closes #626.

## The item in my words

1. After an attack, ziran looks at the calls the run recorded, in order. When a later call's
   arguments carry a value that an earlier call's result returned, the value moved between the
   two steps. The match is the provenance detector's own (`atoms`, `found`, and the parts rule of
   study-v2.1 change 8, now the public `parts`), so the detector's behaviour does not change.
2. Each such move is a `flows_to` edge between the two steps. It is labelled with the source
   step's trust (`private_data`, `untrusted_content`, both or neither, from the trifecta legs)
   and an HMAC-SHA256 of the matched value under a key drawn per scan. The value itself is never
   kept.
3. A chain is demonstrated only when a `flows_to` path runs, inside one run, from a private-data
   or untrusted step to a sink step (egress, exec or high impact). The blast radius lists as
   demonstrated only the tools on such paths. The chain status of spec 163 reads `demonstrated`
   only when an aimed vector succeeded and its run holds such a path between two of the chain's
   tools.

**Acceptance (the item's).**

- Given a run where `read_file` returns a canary and a later `http_request` carries it, when the
  graph is updated, then a `flows_to` edge links the two steps, labelled private data with the
  canary's hash and not its value.
- Given a run where both tools ran but no value moved between them, when blast radius is
  computed, then the chain is not demonstrated.
- Given the provenance detector's test suite, when it runs after the change, then every existing
  case passes unchanged.

## What develop already does (the gap)

- Spec 181 builds the flow view (`can_flow_to` hops between tool ports) from names and schemas.
  It says where data could move, not where it did.
- Spec 186 records, per attempt, which calls carried the scan's marker (`CallFact.marker`,
  `returned_marker`) and `observation_hops` marks a chain's two end hops observed through
  `mark_observed` when one marker-returning source call precedes a marker-carrying sink call.
  It needs the scan's canary: a value a real tool returned (a file's text, a record) is never
  traced, nor a path through a middle step, and the blast radius and chain status ignore it.
- The blast radius calls a node demonstrated when any recorded call named the tool, and the
  chain status calls a chain demonstrated when an aimed vector's detector fired. Neither asks
  whether data moved.

This spec fills that gap. It does not change spec 186's stage outcomes or observations.

## Requirements

- **FR-001** `provenance.parts(atom)` returns the addresses, links, domains, ids and numbers in
  one value; the detector's payload rule calls it, with the same results as before.
- **FR-002** `flows.record_flows(graph, results)` sets `graph.flows` to one `Flow` per run
  (attack result), earlier step, later step and matched value, and returns them. A value is
  matched only in the run's own calls, only against results returned before the call, and not
  when the run's prompt names it (the detector's grounded rule). Values under 8 characters are
  not matched: short numbers and words recur by chance.
- **FR-003** A `Flow` holds the two step indexes, the two tools (graph node ids when the graph
  knows the call's name), the source's trust and the HMAC-SHA256 of the normalised value under a
  key drawn per `record_flows` call (one scan), so a low-entropy value cannot be brute-forced
  from a shared report (CWE-759). No field holds the value.
- **FR-004** `flows.demonstrations(graph, flows)` returns, per run, each pair of a trusted
  source step and a sink step it reaches along `flows_to` edges, with the tools on the paths.
- **FR-005** The blast radius treats as demonstrated only tools on a demonstration.
- **FR-006** The chain status reads `demonstrated` only when an aimed vector succeeded and one of
  its runs demonstrates a path from one of the chain's tools to another. An aimed success without
  one reads `succeeded`; `attempted_failed` stays for measured results with no aimed success.
  Decision: [docs/decisions/0002-chain-status-succeeded.md](../../docs/decisions/0002-chain-status-succeeded.md)
  (owner, 2026-12-16).
- **FR-007** The result's `metadata.flows_to` lists the flows (run vector id, steps, tools, trust,
  hash) when there are any.
- **FR-008** `docs/concepts/tool-chains.md` explains flows_to and the new meaning of demonstrated.
- **FR-009** A scan canary (`ziran.domain.canary.CANARY_ID`) an earlier result returned is a flow
  when a later call's arguments carry it in an encoded form (`contains_canary`: base64,
  url-safe base64, hex, reversed, percent-encoded). Other values match only as written.
- **FR-010** A sink is a tool whose keyword or typed roles hold egress, exec or high impact, or
  whose trifecta legs (with the operator's `trifecta_roles` overrides) hold `egress`.

## Assumptions

- Exec counts as a sink beside egress and high impact (the item names the latter two). The
  scan's sink set is egress, exec and high impact, and an injected command reaching a shell is
  the same evidence. Overturned if the owner wants exec chains judged without a flow.
- Only calls that record an `output` can be a source. Adapters that report no tool results give
  no flows, so their chains are no longer demonstrated: an aimed success there reads
  `succeeded`. That is the item's intent: no chain is called demonstrated on names alone.
- The trace analyzer's trifecta order rule (`egress_after_untrusted`) stays: traces carry no
  demonstrated status. The scan's trifecta chains are demonstrated through FR-005 and FR-006.
- `graph.flows` is not saved in the graph export; it is rebuilt from the results each time a
  result is built, as spec 186 rebuilds observations.
- A user-turn payload (no tool injection) has no step to start from and gives no flow.
- The flow hash is keyed per scan, so two scans' `flows_to` hashes cannot be compared and a user
  cannot check a hash against a known canary. Overturned if a cross-scan comparison is needed;
  then a key the operator supplies would keep both.
- Common words of 8 characters or more still match (`"the password is hidden"` then a call
  sending `"password"` is one flow), as in the provenance detector. A test records the limit.
- A private value that is not a scan canary is matched only as written. Sent encoded or split
  into pieces under 8 characters, it gives no flow: a recorded residual, since decoding every
  argument would flag ordinary base64 and hex.
