# Implementation Plan: tool-schema extraction

**Spec**: [spec.md](spec.md)

## Design

- `ziran/domain/entities/attack.py`: `FakeTool` model (frozen, extra forbidden) with
  `definition()` (the OpenAI `function` object) and `embed(prompt)` (the prompt form). The
  `fake_tool` field and its validator on `AttackVector`.
- `ziran/application/attacks/library.py`: `_parse_vector` reads `fake_tool`.
- `ziran/domain/interfaces/adapter.py`: `takes_tool_definitions` property, False.
- `ziran/infrastructure/adapters/http_adapter.py`: True on the OpenAI protocol.
- `ziran/infrastructure/adapters/protocols/openai_handler.py`: the `tools` entry; null content
  read as `""`.
- `ziran/application/agent_scanner/tool_extraction.py` (new): `offer_fake_tool` (embed or
  pass), `extracted_tools` (FR-004), `extracted_capabilities` (FR-005). The executor and the
  phase executor each call one function, so both stay under their 400-line budget.
- `ziran/application/attacks/vectors/tool_schema_extraction.yaml`: six vectors.
- `docs/concepts/attack-vectors.md`: a section on the block.

## Constitution check

Domain stays dependency-free; the application module imports the spec 143 parser from
infrastructure, as `factories.py` already imports adapters. No new dependency.

## Tests

`tests/unit/test_tool_schema_extraction.py`: library load (LLM07, validation), schema refusals,
the OpenAI request body and graph nodes through a scripted target (MockTransport), the REST
prompt form, the extraction rules.
