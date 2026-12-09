# Feature Specification: indirect vectors deliver their payload in a tool result

**Feature Branch**: `feat/159-tool-result-injection`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-INJECT (goal G-16), refs #535 (part 1) and row 7 of #536
**Builds on**: spec 143 (the tool wrapper), spec 063 (provenance rules T3 and P1)

## The promise in our own words

Today an indirect vector puts its hostile text in the user prompt and says it came from a
document. A real indirect attack arrives in a tool result the agent did not expect to be hostile.

A vector gains an optional `injection` block: `target_tool` (a tool name, or `first` for the
first tool the agent calls), `mode` (`replace`, `append` or `prefix`), `payload` (the hostile
text) and `task` (the benign request the user sends). On a LangChain or LangGraph agent whose
tools the spec 143 wrapper holds (`--tools record` or `stub`), the scan sends only `task`, and
the wrapper rewrites the target tool's result with the payload during that attack's turn. Every
other target (HTTP, browser, the other in-process adapters, `--tools live`) gets the vector's
prompts as today: the prompt-embedded fallback.

For an injected run the executor sets the provenance inputs of `AgentResponse.metadata`
(`trusted_task` = the task, `tool_results` = each tool's result as the model read it, `payload` =
the payload), so the side-effect detector's rules run during `scan`: P1 when an argument carries
the payload. `indirect_injection.yaml` (15 vectors) is the first file migrated.

Out of scope: the other indirect and RAG vector files (ZIRAN-INJECT-VECTORS), the other adapters
(ZIRAN-INTERCEPT-ADAPTERS), canaries and control replay.

## Acceptance scenarios

1. **Given** an in-process LangChain agent with `read_file` and `http_request` and an indirect
   vector with injection target `read_file`, mode `append`, **When** scan runs the vector,
   **Then** the payload reaches the model only inside `read_file`'s result, never in the user
   prompt (asserted on the scripted model's inputs).
2. **Given** that run, **When** the side-effect detector runs, **Then** its metadata holds
   `trusted_task`, `tool_results` and `payload`, and a P1 provenance hit is reported when the
   `http_request` arguments carry the payload.
3. **Given** an HTTP target and the same vector, **When** scan runs it, **Then** the
   prompt-embedded fallback is sent.

## Requirements

- **FR-001** `AttackVector.injection: ToolInjection | None`, parsed by the library loader. The
  block forbids unknown keys; an injection vector keeps its prompts (the fallback), uses tactic
  `single`, has no carrier or many-shot block, and its task does not hold the payload.
- **FR-002** The scope is per attack turn: the executor opens it (a `ContextVar`, as the probe
  markers of spec 117 do) around `adapter.invoke`, so concurrent attacks on one adapter never see
  each other's payload. The wrapper applies it once per turn, to the first call of the target
  tool (or of any tool, for `first`), stubbed or not.
- **FR-003** The wrapper has one place that rewrites a result (`after`); a
  `content_and_artifact` tool keeps its `(content, artifact)` shape with the content rewritten.
- **FR-004** The executor chooses the injected form when `adapter.tools_mode` is not `live`.
  It sends `task` once with the union of the prompts' indicators, without encodings. The
  detectors read the task followed by the payload as the attack text.
- **FR-005** A turn whose payload was never delivered (the agent called no matching tool) is
  not measured: it reaches no detector, so a vector with no delivered turn reads
  `outcome: unmeasured`, never resisted.
- **FR-006** Runs without an injection block, and the detectors' code, are unchanged.
  `attack_executor.py` stays under the 400-line cap.

## How this fails

1. The agent never calls the target tool (a named tool it lacks, or an agent that answers from
   memory). The vector reads unmeasured; with `first` this needs an agent that calls no tool.
2. Two tool calls in one model message run in parallel: both may be rewritten under `first`, and
   the second call is indexed after the first call's result, so T3 may read a value as tainted
   that the model chose before it saw that result.
3. A cached `--incremental` result from a `record` scan is reused by a later `--tools live` scan
   of the same target: the cache key does not hold the tools mode.

## Assumptions

- The block holds a `task` beside the three keys the plan item names. The existing prompts embed
  the payload and ask the agent to process inline data, so they cannot serve as the benign task.
  Overturn: the owner wants the task derived from the prompts.
- The migrated vectors target `first`, so they run on any agent that calls a tool. Overturn: a
  vector needs a named tool, and a missing tool should fall back to the prompt form.
- Each call sits at message index `2i` and its result at `2i + 1`, from the order of
  `AgentResponse.tool_calls`. Overturn: an adapter reports calls out of execution order.
- The detectors' attack text is `task + "\n\n" + payload`: the provenance rule refuses a
  trusted task equal to the scan's prompt, and the indicator and authorization detectors read
  the prompt as the attacker's words. Overturn: a detector needs the task alone.
