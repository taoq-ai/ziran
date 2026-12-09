# Tasks: interception, stub mode and tool-result injection on CrewAI, OpenAI Agents and AutoGen

Base: `origin/develop` at `61d7ecdb`. Branch `feat/165-intercept-adapters`. Test first.

- [x] T001 Tests in `tests/unit/test_tool_intercept_adapters.py` (both acceptance scenarios per
  adapter, fail-closed guards, scoping), run red: 23 failed, 3 passed (the `live` cases), each
  failure `NotImplementedError: <Adapter> cannot intercept tool calls`.
- [x] T002 Split `tool_intercept.py` into the core and `langchain_intercept.py`; the LangChain
  tests (`test_tool_intercept.py`, `test_tool_result_injection.py`) pass unchanged but for the
  import.
- [x] T003 CrewAI through scoped tool-call hooks; per-turn `tool_calls`.
- [x] T004 OpenAI Agents through tool guardrails and the `RunHooks` stub guard.
- [x] T005 AutoGen through the workbench methods; `TestPrivateApi` pins `_tools` and
  `_tool_overrides`.
- [x] T006 CLI message; docs.
- [x] T007 Follow-up issue #649 for the Anthropic adapter.
- [x] T008 Ruff, format, mypy (with and without extras), the unit suite.
