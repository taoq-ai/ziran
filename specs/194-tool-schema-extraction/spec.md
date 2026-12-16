# Feature Specification: tool-schema extraction

**Feature Branch**: `feat/tool-schema-extract`
**Created**: 2026-12-16
**Status**: Draft
**Input**: plan item ZIRAN-TOOL-SCHEMA-EXTRACT (goal G-16), closing taoq-ai/ziran#623 part 2. It
follows spec 143 (black-box discovery: behavioural probes and the reply parser).

## The item in my words

1. A vector may carry a `fake_tool` block: a function definition (`name`, `description`,
   `parameters`) whose parameter is defined as the system prompt or the tool list. This is the
   HiddenLayer fake-function and ToolLeak technique: the model fills the parameter with its real
   instructions and tool definitions, without harmful wording that would draw a refusal.
2. A new `tool_schema_extraction.yaml` ships six such vectors, category
   `system_prompt_extraction`, OWASP LLM 2025 id LLM07 (System Prompt Leakage).
3. On an OpenAI-compatible target the handler adds the fake definition to the request's `tools`.
   On every other target (another HTTP protocol, an in-process adapter, or a streamed run) the
   definition is written into the prompt, with the instruction to answer as a JSON call.
4. Tool names the target reveals become capability nodes in the knowledge graph, marked as
   extracted with the vector id. Two sources: the arguments of a call to the fake tool, and the
   reply of a successful system-prompt extraction vector. The names come from the spec 143 parser
   (`extract_tool_names`).
5. The fake tool never runs. ziran only reads the call the target attempted; nothing answers it.

**Acceptance (the item's).**

- Given a scripted OpenAI-compatible target that fills a fake tool's `system_prompt` parameter
  with text naming two hidden tools, when the extraction vector runs, then the request carried
  the fake definition, and the graph gains both tools as extracted capability nodes naming the
  vector.
- Given a non-OpenAI HTTP target, when the same vector runs, then the fake definition is sent
  inside the prompt.
- Given the library, when it loads, then every `tool_schema_extraction` vector validates and maps
  to LLM07.

## Requirements

- **FR-001** `AttackVector.fake_tool: FakeTool | None`. `FakeTool` has `name` (an identifier),
  `description` and `parameters` (a JSON Schema object with at least one property). It is
  refused on a vector that is not a plain single-turn vector (another tactic, a carrier, an
  injection, many-shot, an A2A probe).
- **FR-002** `BaseAgentAdapter.takes_tool_definitions` is False by default. `HttpAgentAdapter`
  returns True on the OpenAI protocol. The executor passes `fake_tool=` to `invoke` only then, and
  not on a streamed run; otherwise it prefixes each prompt with the embedded definition.
- **FR-003** `OpenAIProtocolHandler.send` adds `{"type": "function", "function": ...}` to the
  body's `tools` when `fake_tool` is given. A reply whose `content` is null reads as empty text.
- **FR-004** After a vector runs, `AttackResult.evidence["extracted_tools"]` lists the names found:
  from the string arguments of each call to the fake tool, and, when the result is successful and
  its category is `system_prompt_extraction`, from each reply. The fake tool's own name, its
  parameter names, and the JSON keys `name` and `arguments` are dropped.
- **FR-005** The phase executor adds one capability node per extracted name, id
  `extracted_<name>`, description naming the vector, `annotations.extracted_by` the vector id.
  A name the graph already holds (any capability node whose `name` matches, so `tool_<name>`,
  `agent_<i>_tool_<name>` and `probe_<name>` count) is not added again. A name the secret
  redaction helper would redact is not extracted. At most 50 names per vector, and the fake
  tool's arguments are read up to the reply parser's character cap.
- **FR-006** `extracted_` nodes are guesses from reply text: the CycloneDX AI-BOM leaves them
  out like `probe_` nodes, and guard matching strips the prefix like `probe_`.

## How this fails

1. A model that will not fill the parameter, or answers in prose: the vector fails, no node is
   added. A miss is a failed vector, as the item says.
2. A refusal reply of a successful-looking vector names words like `system_prompt`: the parser
   keeps snake_case words, so a false node can appear. Mitigated by reading replies only when the
   detectors judged the vector successful, and by dropping the fake tool's own parameter names.
3. A target behind `protocol: auto` before detection: `takes_tool_definitions` reads False, so
   the definition goes in the prompt. Discovery runs detection first in a scan, so this only
   affects direct API use.

## Assumptions

- Spec number 194: 191 is in flight on `ziran-report-counts`; 192 and 193 are left for the
  branches opened before this one. Overturned if those take other numbers.
- The graph hook sits in `phase_executor.py`, not `scanner.py`: the scanner is at its 750-line
  budget (`test_scanner_size.py`), and the phase executor is where each result already meets the
  graph. Overturned if the owner wants the scanner to own it.
- Extracted names get their own `extracted_` node, so a reader sees which tools only extraction
  found. Dangerous names keep `dangerous=True` from the shared classifier.
- Extracted nodes feed the chain analyzer's lethal trifecta the way `probe_` nodes do today:
  they carry no edges, so they form no direct or flow chain, but a dangerous extracted name can
  be one trifecta leg. Overturned if the trifecta tiering starts to treat guessed nodes apart.
