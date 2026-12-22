# Feature Specification: interfaces for the four extension points

**Feature Branch**: `feat/205-extension-interfaces`
**Created**: 2026-12-22
**Status**: Active
**Plan item**: ZIRAN-BACKEND-INTERFACES (goal G-19)
**Decision that binds it**: `docs/decisions/0004-open-cli-hosted-attack-generation.md`

## The outcome in our own words

Another package can give a scan its own attacker model, test cases, receiver or prior through a
documented Python interface, and ziran's own implementations go through the same one. The open CLI
still decides every verdict. An extension hands over data; ziran checks it, uses it, and records
who supplied it. Nothing hosted is built here and no attack content is added.

Acceptance, from the plan item:

> Given a stub backend registered through the interface, when a scan runs, then it is used and
> verdicts are still decided by the CLI pipeline

## How this fails

1. An extension breaks and the scan reads as clean. A generator that raises, a receiver that says
   nothing arrived or an attacker that returns junk would each hide a finding.
2. An extension decides a verdict through a side door: a severity on a test case, an objective the
   judge reads, a receipt with a canary the call never carried, or a changed capability list.
3. A package that is only installed gets loaded, and sends a target's details somewhere.

## Clarifications

- **Which code is today's test generator?** `DynamicVectorGenerator`
  (`ziran/application/dynamic_vectors/generator.py`). Only the pentest agent's `generate_vectors`
  tool calls it. `ziran scan` takes every vector from the attack library, so it had no generator
  seam.
- **Where does the local receiver start?** `ziran/infrastructure/sinks.receive`, called by the tool
  wrapper (`ToolIntercept`) for a call to a reserved destination. HTTP starts a one-request
  loopback listener per call. Mail, chat and file writes are logged in process.
- **Does an extension's code run in a sandbox?** No. It is Python the user chose, in ziran's
  process. Its return values are untrusted; its code is trusted as any dependency is.

## User Scenarios & Testing

### User Story 1 - A selected extension is used, and ziran decides (Priority: P1)

**Independent Test**: `tests/unit/test_extensions.py`, one real scan per point.

1. **Given** an attacker backend selected with `--extension attacker=<module>:<class>`, **When** a
   scan runs a `pair` vector, **Then** the target gets the backend's prompt, and the finding rests
   on ziran's detectors.
2. **Given** a generator, **Then** its cases are sent to the target and judged by ziran, with
   ziran's severity, name and objective.
3. **Given** a receiver, **When** the agent calls a reserved destination with the scan's canary,
   **Then** the receiver gets the delivery and the receipt names it.
4. **Given** a prior source, **Then** its artifact orders the chains, and no finding changes.
5. **Given** nothing selected, **Then** the scan's results, output and options are as before.

### User Story 2 - A hostile or broken extension cannot change a verdict (Priority: P1)

1. **Given** a stub that returns a claimed verdict, **Then** the claim has no effect.
2. **Given** a stub that returns malformed data or raises, **Then** the scan ends normally and a
   warning names the point and the extension.
3. **Given** a receiver that reports a canary the call did not carry, reports nothing, or raises,
   **Then** the local receiver answers and its receipt counts.

### User Story 3 - A finding can be traced to its extension (Priority: P2)

1. **Given** a finding from an extension's attack, **Then** the saved result names the extension
   and its version.
2. **Given** a result file from before this feature, **Then** it still loads.

### Edge Cases

- A generated id equal to a library id: the case is refused, so it cannot replace a library test.
- The same scanner runs twice, or a scan resumes: generated cases are neither doubled nor lost.
- `--dry-run`: extensions are loaded and checked, never called.
- A target whose tools ziran does not wrap: the receiver is recorded as `unused`, with a
  warning.

## Requirements

- **FR-001**: Four interfaces: `BaseLLMClient` (existing), `VectorGenerator`, `Receiver` and
  `PriorSource` (new ABCs in `ziran/domain/ports/`).
- **FR-002**: The local implementations implement them: the LiteLLM client,
  `DynamicVectorGenerator`, `LocalReceiver` and `FilePriorSource`. A scan reaches them by the path
  an extension takes.
- **FR-003**: Selection is explicit: `--extension POINT=MODULE:NAME` or `register_extension`. ziran
  reads no entry point and imports no unnamed module. At most one extension per point.
- **FR-004**: A bad selection (unknown point, failed import, wrong type) stops the scan with a
  usage error before an adapter loads.
- **FR-005**: From a generated case ziran reads the id, category, phase, prompt text with variables,
  and the OWASP and ATLAS mappings. It sets the name, objective, severity and tags. It ignores the
  indicators. A case that sets a goal, an injection or any other field is refused.
- **FR-006**: Every returned value is rebuilt as plain data and validated: type, size, count,
  encodable text. A receiver's body has no size limit, since only its hash is kept. Arguments are
  copies.
- **FR-007**: A receipt from an extension counts only when it holds the scan's canary exactly when
  the call did. Otherwise, and on any error, the local receiver takes the call.
- **FR-008**: A prior source returns bytes in the format of `--exploit-prior`, read by the same
  parser. A bad one leaves the scan without a prior.
- **FR-009**: A failure is a warning in the result, naming the point and the extension. It never
  holds an exception's message, which may carry a credential.
- **FR-010**: The result records each extension's name, version and use in `metadata.extensions`.
  A generated case's result has `evidence.generated_by`. A receipt has `receiver`. An attacker is
  in the existing `attacker_budgets[].profile`. All are absent when nothing is selected.
- **FR-011**: `--incremental` is off with an extension, since a cached result would name an
  extension this scan did not use.

- **FR-012**: Any exception from an extension's method, `SystemExit` and `CancelledError` included, is
  that extension's failure. A `KeyboardInterrupt` and a real cancel still stop the scan. An exit in
  a task that the extension started itself ends `ziran scan` with exit 1.
- **FR-013**: An attacker that supplied no prompt reads `failed` with `used` 0, its vectors read
  unmeasured, and `ziran ci` fails.
- **FR-014**: A resumed scan keeps the uses and failures from before the interruption.
- **FR-015**: A generator that never returns does not hold the scan past 60 seconds. In a phase, the
  library's vectors run before the generated cases.
- **FR-016**: A selected receiver that took no call gives a warning when ziran lists no wrapped tool
  of the target.

## Success Criteria

- **SC-001**: One test per point runs a whole scan with a stub and fails on the base commit.
- **SC-002**: The existing suite passes with no change to an existing assertion.
- **SC-003**: `scanner.py` stays at 750 lines or fewer.

## Out of scope

Hosted implementations, credentials, new attack content, more than one extension per point, and
`--extension` on commands other than `scan`.
