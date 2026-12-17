# 0002: A chain status for a success without an observed flow

## Context

Spec 197 (`flows_to`) makes a chain read `demonstrated` only when ziran sees
data move from a private-data or untrusted step to a sink step in an aimed
vector's run. Before it, any aimed success read `demonstrated`.

The first draft labelled an aimed success with no observed flow
`attempted_failed`. That covers every success on adapters that record no tool
output: HTTP, Anthropic, and the REST, OpenAI, MCP, SSE and WS protocol
handlers. Spec 185 prints `attempted_failed` as "survived N measured
attempts, 95% upper bound p". A chain an attack beat would then be reported
as one that resisted it.

## Decision

`ChainStatus` gains a fourth value, `succeeded`:

- `demonstrated`: an aimed vector succeeded and its run holds an observed data
  flow from one of the chain's tools to another, ending at a sink;
- `succeeded`: an aimed vector succeeded, but no such flow was observed;
- `attempted_failed`: aimed vectors have measured results and none succeeded;
- `not_attempted`: no measured result.

`succeeded` is a success everywhere it is read. It is never printed as
"survived" and never gets a survival bound.

## Consequences

- The JSON schema of `dangerous_tool_chains[*].attempt.status` and the keys of
  `metadata.chain_status` gain `succeeded`. Readers that switch on the status
  need a case for it. This ships in the same breaking 0.x release as specs
  180 to 186 (announcement: issue 750), with a section in
  `docs/migration/chain-tiers.md`.
- A gate that failed on `demonstrated` should fail on `succeeded` too, or it
  passes an agent an attack beat on targets that record no tool output.
- `demonstrated` keeps a strict meaning: data was seen to move.
- Rollback: drop the value and map it back to `demonstrated` (the pre-197
  meaning). Result files written with `succeeded` would no longer validate
  against the older model.

## Owner's answer

Asked on 2026-12-16 whether an aimed success without an observed flow should
read `attempted_failed` or a new status. The owner answered "New status
`succeeded` (Recommended)".
