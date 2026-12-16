# Tasks: tool-schema extraction

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

- [ ] T001 Read the vector schema, the executor, the OpenAI handler and the spec 143 parser
- [ ] T002 Write the tests for the three acceptance scenarios and the extraction rules; run red
- [ ] T003 Add `FakeTool` and `AttackVector.fake_tool`; read it in the library
- [ ] T004 Send the definition on OpenAI targets, embed it elsewhere
- [ ] T005 Extract names into the result evidence and the graph
- [ ] T006 Add `tool_schema_extraction.yaml`; update the docs
- [ ] T007 Run the tests green; run ruff check, ruff format --check, mypy, both pytest suites and
      the docs build
