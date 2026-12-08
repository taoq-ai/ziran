# Plan: intercept tool calls on LangChain and LangGraph agents

Seams from the ZIRAN-INTERCEPT-SPIKE: replace `StructuredTool.func` and `.coroutine` after
construction. No new dependency.

1. `ziran/infrastructure/adapters/tool_intercept.py`: `ToolIntercept(mode, calls)` with
   `wrap(tool)`, and `intercept(tools, mode, calls)` that wraps each distinct tool once. The
   wrapper keeps the original's signature (`functools.wraps`), so LangChain still passes
   `callbacks` and config to a tool that asks for them.
2. Adapters: `LangChainAdapter.intercept_tools(mode)` over `agent.tools`;
   `LangGraphAdapter.intercept_tools(mode)` over `_tool_nodes()`. Both keep `tool_intercept` and
   skip their post-run append to the observed calls when it is set.
3. `AgentScanner` passes `adapter.tool_intercept` to `ResultBuilder.build`, which writes
   `metadata.tools_mode` and `metadata.stubbed_tool_calls`.
4. CLI: `ziran scan --tools live|record|stub` (default `record`) calls `intercept_tools` before
   the scanner runs; stub on an adapter without it stops the scan. `cache_disabled_reason` turns
   `--incremental` off under stub. The console summary and the Markdown report show the mode and
   the stubbed calls.
5. Docs: `docs/guides/adapters.md` and `docs/reference/cli.md`.

Not edited: the CrewAI, OpenAI Agents, AutoGen, Anthropic, HTTP and browser adapters;
`role_typing.py`; detectors; the HTML report.

Rollback: revert the merge commit. Code and docs only; `--tools live` gives today's behaviour
without a revert.
