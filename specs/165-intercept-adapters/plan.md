# Plan: interception, stub mode and tool-result injection on CrewAI, OpenAI Agents and AutoGen

Seams from the ZIRAN-INTERCEPT-SPIKE (2026-12-08), moved to each framework's own hook where it
has one. No new dependency.

1. `ziran/infrastructure/adapters/tool_intercept.py`: the framework-free core. `ToolIntercept`
   (`stubs`, `before`, `after`, `refuse`, `wrapped`, `stubbed`) and `InterceptsTools`, the port
   members and `_observe`. It imports role typing and `inject`, no framework.
2. `ziran/infrastructure/adapters/langchain_intercept.py`: the LangChain binder moved from
   `tool_intercept.py` (`LangChainIntercept.wrap`, `_StubGuard`, `intercept`,
   `InterceptsLangChainTools`), on the core's `before` and `after`. The LangChain and LangGraph
   adapters import it.
3. `crewai_adapter.py`: `intercept_tools` builds the policy and lists the crew's sanitized tool
   names. `invoke` runs `kickoff` in a thread inside `crewai.hooks.dispatch.scoped_hooks`, with a
   `PRE_TOOL_CALL` hook (record, block when stubbed) and a `POST_TOOL_CALL` hook (canned or real
   result through `after`). The hooks fill a per-turn list that becomes `tool_calls`.
4. `openai_agents_adapter.py`: `intercept_tools` appends a `ToolInputGuardrail` and a
   `ToolOutputGuardrail` to every `FunctionTool` of the handoff tree, once per object; a hosted
   sink raises under stub. `invoke` passes a `RunHooks` guard under stub that refuses any tool
   object without the guardrails. `_observe` replaces the plain extend.
5. `autogen_adapter.py`: `intercept_tools` replaces `call_tool` and `call_tool_stream` on each
   workbench instance (AgentChat has no tool hook) and lists `StaticWorkbench` names; under stub
   it stops at an agent that is not an `AssistantAgent` or `UserProxyAgent`. `_observe` replaces
   the plain extend.
6. CLI: the `--tools stub` error names the five adapters.
7. Docs: `docs/guides/adapters.md` (seams and limits), `docs/reference/cli.md`,
   `docs/concepts/attack-vectors.md`.
8. Follow-up issue for the Anthropic adapter (#649).

Not edited: the domain port, the executor, the detectors, the Anthropic adapter.

Rollback: revert the merge commit. `--tools live` turns the wrappers off without a revert.
