# Feature Specification — Stub identifies wrapped tools by object

**Status** Active

**Plan item** ZIRAN-STUB-IDENTITY (G-16), follows specs 143 and 171

In my words: under `--tools stub`, with or without `--exploit-scope`, a LangChain or LangGraph
tool object ZIRAN did not wrap must never run, even when it shares a name with one it did wrap.
The exploitation docs promise only what the binders deliver, the reports keep a pipe in a model
name inside its table cell, and the unit suite runs without `uv` or network.

- The LangChain fail-closed guard (`_StubGuard`) lets a call through only when the tool carries
  the per-intercept, per-tool tag (`<marker>:<name>`) that `LangChainIntercept.wrap` adds to the tool
  object for its own name. LangChain passes a tool's own tags to `on_tool_start` and does not pass them
  to child runs. A same-named, unwrapped object, or a renamed copy of a wrapped tool, is refused
  with `ToolRefusedError` before its body runs.
- CrewAI, OpenAI Agents and AutoGen already decide by hook or object, not by name. CrewAI hooks
  every call of the kickoff; AutoGen wraps workbenches by object; OpenAI's guard matches
  `id(tool)`. Their `wrapped` name sets only deduplicate recorded calls. The Anthropic adapter
  runs no tool loop. Their known misses stay listed in the adapters guide.
- The `--exploit-scope` help and the red-teaming concept say no tool ZIRAN wraps runs and point
  to the interception limits.
- `pocs/` keeps payloads, like the JSON result: the docs and the `--include-payloads` help say
  so. PoC generation is unchanged.
- The Markdown attacker-budget table escapes `|` in both cells.
- `test_package_version` moves to the integration suite and skips when `uv` is missing.

## Acceptance

1. A LangGraph custom node calling a second same-named instance of a wrapped tool, scanned with
   `--tools stub` with and without a scope: the body never runs and the call is refused. The
   same holds for a renamed `model_copy` of the wrapped tool with its own `func`, sync and async.
2. Without `--include-payloads`, HTML and SARIF carry no prompt or reply, and the docs state
   that the JSON and `pocs/` keep them.
3. A model name or vector id with `|` keeps the budget row at two cells.
4. Without `uv` or network, the unit suite does not run `test_package_version`.
