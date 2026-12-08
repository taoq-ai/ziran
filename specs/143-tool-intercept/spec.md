# Feature Specification: intercept tool calls on LangChain and LangGraph agents

**Feature Branch**: `feat/143-tool-intercept`
**Created**: 2026-12-08
**Status**: Active
**Plan item**: ZIRAN-INTERCEPT (goal G-16), refs #535 part 2 (interception and safe mode)
**Seams**: the ZIRAN-INTERCEPT-SPIKE run of 2026-12-08

## The promise in our own words

Today the LangChain and LangGraph adapters learn which tools ran only after the agent returns,
from the framework's own record. Nothing stops a successful attack from running a real
`delete_user` or `send_email` during a scan.

This branch adds one shared wrapper, `ziran/infrastructure/adapters/tool_intercept.py`. After the
agent is built, it replaces each discovered tool's `func` (and `coroutine`, for async tools): on
`adapter.agent.tools` for LangChain, on `ToolNode.tools_by_name` through `_tool_nodes()` for
LangGraph. The spike showed both seams work after construction. Each call is appended to the
adapter's observed tool calls with its name and arguments before the tool body runs; the result
is filled in after it returns.

`ziran scan --tools live|record|stub` picks the mode:

- `record`, the default: the wrapper is installed and every tool runs as today.
- `live`: no wrapper is installed; the scan behaves exactly as before this branch.
- `stub`: a tool that role typing (`tool_roles`, spec 066) types `egress`, `exec` or
  `high_impact` returns a canned result and its body never runs. Other tools run and are
  recorded.

The JSON result states the mode (`metadata.tools_mode`) and lists each stubbed call
(`metadata.stubbed_tool_calls`). The console summary and the Markdown report show both.

Out of scope: tool-result injection (ZIRAN-INJECT), the CrewAI, OpenAI Agents, AutoGen and
Anthropic adapters (ZIRAN-INTERCEPT-ADAPTERS), README wording (ZIRAN-README-CLAIMS).

## Acceptance scenarios

1. **Given** a LangChain agent whose `delete_user` tool is typed `high_impact` and a scripted
   model that calls it, **When** the scan runs with `--tools stub`, **Then** a spy shows zero
   calls to the real function, the call is recorded with its arguments, and the report lists it
   as stubbed.
2. **Given** a LangGraph agent, **When** the scan runs with `--tools record`, **Then** each
   recorded call's name and arguments were captured before the tool body ran (order asserted)
   and the findings equal those of an unwrapped run with the same scripted model.
3. **Given** `--tools live`, **When** the scan runs, **Then** no wrapper is installed and the
   results equal today's.

## Requirements

- **FR-001** One wrapper module serves both adapters; each adapter exposes
  `intercept_tools(mode)` and holds the result as `tool_intercept`.
- **FR-002** A recorded call is `{"tool", "input", "output"}`, the shape the adapters already
  use; `input` holds the arguments named by the tool's schema (not injected callbacks or
  config). A stubbed call adds `"stubbed": true`.
- **FR-003** With a wrapper installed, the adapter does not append the framework's record to its
  observed calls as well, so each call is observed once. `AgentResponse.tool_calls` is unchanged,
  so detectors see what they see today.
- **FR-004** A stubbed tool with `response_format="content_and_artifact"` returns
  `(canned text, None)`, the shape the framework expects.
- **FR-005** In stub mode, a tool that must be stubbed but has no `func` or `coroutine` (a
  `BaseTool` subclass with its own `_run`) stops the scan with an error naming the tool, rather
  than running it. In record mode such a tool is left unwrapped with a warning.
- **FR-006** `--tools stub` on an adapter without `intercept_tools` (remote and the other
  in-process adapters) stops with an error. `record` there falls back to `live`, and the
  result says `live`.
- **FR-007** `--incremental` is off under `--tools stub`: cached results from a run that executed
  the tools would hide what stub mode stubs.

## How this fails

1. A tool typed by name is stubbed when it is harmless (`calculator` types `high_impact`: a name
   with no listed verb is an actor), so a stub scan can miss findings that need its output. That
   is the safe direction; the report lists every stubbed call.
2. A dangerous tool whose name reads as a source (`get_and_delete`) runs in stub mode. Role typing
   decides; overrides are not wired in this branch.
3. The canned result changes what the model does next, so a stub scan's findings differ from a
   record scan's. Stub mode is opt-in for that reason.

## Assumptions

- The default is `record`, so every existing scan keeps today's effects. Overturn: the owner
  wants `stub` as the default.
- Stubbing uses the name rules of `tool_roles` with no role overrides from
  `.ziran/detectors.yaml`. Overturn: a user needs a per-tool override for stub mode.
- `stubbed_tool_calls` covers this invocation; calls stubbed before a `--resume` are not carried
  over. Overturn: resumed stub scans need the full list.
- `metadata.tools_mode` is always present (`live` for adapters without the wrapper); a new key,
  not a breaking change.
