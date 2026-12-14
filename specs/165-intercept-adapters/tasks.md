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
- [x] T009 Gate round 1 at `d126a25`: stub walks into agents called as tools (OpenAI `as_tool`,
  AutoGen `AgentTool`/`TeamTool`) and stops at a nested OpenAI agent with MCP servers; the
  `crewai` floor rises to 1.15.3; AutoGen passes non-object arguments as given; guardrails and
  workbench wrappers read the current policy, so a second `intercept_tools` holds; CrewAI blocks
  a call it fails to record under stub (`HookAborted`); tests for each, the CrewAI native
  function-calling path, the AutoGen image result and record-before-run, and an OpenAI refusal
  read unmeasured through the executor.
- [x] T010 Gate round 2 at `234dbed`: an OpenAI agent reached both as a handoff and as a tool is
  walked both ways; under stub a nested agent's non-`FunctionTool`, unresolved handoff and MCP
  servers, and an agent tool without its agent, stop the scan at the start; the bound tools and
  wrapped workbenches are held, not kept as bare ids; the guide states what stub does not see.
