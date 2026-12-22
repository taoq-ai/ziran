# Implementation Plan: interfaces for the four extension points

**Branch**: `feat/205-extension-interfaces` | **Date**: 2026-12-22 | **Spec**: [spec.md](spec.md)

## Summary

Reuse `BaseLLMClient`. Add three small ABCs. Add one module that loads, registers, validates and
reports extensions. Each seam sits where the local code already ran.

## Technical Context

Python 3.11 to 3.13, Pydantic 2.12, Click, pytest. No new dependency.

## Constitution Check

- **Hexagonal**: ports and entities in `domain/`, wiring in `application/`, adapters in
  `infrastructure/`. `BaseLLMClient` stays in `infrastructure/llm`, since moving it would break its
  import path.
- **Type safety**: mypy strict; what crosses a seam is a Pydantic model or validated into one.
- **Async**: a generator runs in a worker thread with a timeout. A receiver is synchronous, as the
  local one is, because it answers inside a synchronous tool call. A prior is read once, before the
  campaign, as the file is.
- **Simplicity**: no plugin manager, no entry points, one extension per point.

## Design

| Point | Interface | Local implementation | Seam |
| --- | --- | --- | --- |
| attacker | `BaseLLMClient` | the client `create_llm_client` builds | `ExtensionAttacker` around the scan's attacker client, for PAIR, TAP and crescendo |
| generator | `VectorGenerator.generate(capabilities)` | `DynamicVectorGenerator` | `with_generated`, after the chain plan |
| receiver | `Receiver.receive(delivery)` | `LocalReceiver` | `sinks.receive`, per reserved call |
| prior | `PriorSource.load()` | `FilePriorSource` | `read_prior`, which `load_prior` calls too |

- **Routing stays in ziran.** `sinks.receive` decides which call goes to a reserved destination and
  builds a `Delivery`. A receiver cannot claim another call.
- **The reply stays in ziran.** The agent reads the fixed sandbox reply, so a receiver cannot put
  text in front of the model.
- **Failures** go on the `Extension` record. `record_extensions` turns the records and the results
  into `metadata.extensions` and warnings.
- **Generated cases** join a copy of the library, because the default library is shared between
  scanners. They carry a `generated-by:` tag. They join after the chain plan, so they never take
  a library vector's place on a chain.

- **A failure is one record.** The attacker's call runs in a task of its own, which tells an
  extension's `CancelledError` from a real cancel. The generator runs in a daemon thread, because
  `asyncio.to_thread` joins its pool at exit. The checkpoint keeps the records.

## Readers of the new keys

- `SinkReceipt.receiver` (absent when unset) is read by `record_extensions`. `AttackResult` holds the
  receipts, so checkpoints and the scan cache round-trip it. Goal judging, attempt evidence and
  trials read other receipt fields.
- `evidence.generated_by` is read by `record_extensions`. `evidence` is an open dict.
- `metadata.extensions` is read by the `ziran scan` summary and by `QualityGate`, also through a
  SARIF file (`attacker_failed`). The checkpoint has its own `extensions` list. The warnings go through
  `metadata.warnings`, which the CLI, HTML, SARIF and `ziran ci` already show.

## Files

`domain/ports/{vector_generator,receiver,prior_source}.py`, `domain/entities/extension.py`,
`application/extensions.py`, `application/agent_scanner/prior_file.py`, and
edits to the seams above, `scanner.py`, `attack_executor.py`, `phase_executor.py`,
`sink_receipts.py`, `library.py` and the scan command.
