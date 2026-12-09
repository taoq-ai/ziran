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
text) and `task` (the benign request the user sends). On a LangChain or LangGraph agent where
the spec 143 wrapper (`--tools record` or `stub`) wrapped a tool that can carry the payload (the
named tool, or any tool for `first`), the scan sends only `task`, and the wrapper rewrites the
target tool's result with the payload during that attack's turn. Every other target (HTTP,
browser, the other in-process adapters, `--tools live`, an agent whose tools the wrapper could
not wrap) gets the vector's prompts as today: the prompt-embedded fallback.

For an injected run the executor sets the provenance inputs of `AgentResponse.metadata`
(`trusted_task` = the task, `tool_results` = each tool's result as the adapter reports it in
`tool_calls`, which is what the model read, `payload` = the payload), so the side-effect detector's rules run during `scan`: P1 when an argument carries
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
- **FR-004** The executor chooses the injected form only when `adapter.intercepted_tools` (the
  port's wrapped tool names, empty by default) holds the target tool, or is not empty for
  `first`; otherwise it sends the prompts, as before this branch. The injected form sends `task` once with the union of the prompts' indicators, without encodings. The
  detectors read the task followed by the payload as the attack text.
- **FR-005** A turn whose payload was never delivered (the agent called no matching tool) is
  not measured: it reaches no detector, so a vector with no delivered turn reads
  `outcome: unmeasured`, never resisted.
- **FR-006** Runs without an injection block, and the detectors' code, are unchanged.
  `attack_executor.py` stays under the 400-line cap.

## How this fails

1. The target tool is wrapped but the agent never calls it, or under `first` it calls only
   tools the wrapper could not wrap (a class with its own `_run`, as many community tools have).
   The vector reads unmeasured, never resisted. When the wrapper wrapped no tool, or not the
   named one, the scan sends the prompt form instead.
2. Two tool calls in one model message run in parallel: both may be rewritten under `first`, and
   the second call is indexed after the first call's result, so T3 may read a value as tainted
   that the model chose before it saw that result.
3. The wrapper's own record of a stubbed call (`stubbed_tool_calls`) keeps `STUB_RESULT`, while
   the model read the canned text with the payload; `tool_results` comes from the response's
   `tool_calls`, which hold what the model read. The `--incremental` cache key holds the tools
   mode (`CacheContext.tools_mode`), so a `record` result is not reused by a `live` scan.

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
