# Feature Specification: interception, stub mode and tool-result injection on CrewAI, OpenAI Agents and AutoGen

**Feature Branch**: `feat/165-intercept-adapters`
**Created**: 2026-12-09
**Status**: Active
**Plan item**: ZIRAN-INTERCEPT-ADAPTERS (goal G-16), refs #535
**Builds on**: spec 143 (the tool wrapper), spec 160 (tool-result injection), spec 162
(corroboration)

## The promise in our own words

`ziran scan --tools record|stub` and the tool-result injection of indirect vectors work today on
LangChain and LangGraph agents only. The other in-process adapters run their tools without a
wrapper: the result reads `live`, `--tools stub` stops the scan, and an indirect vector falls
back to the prompt-embedded form.

This change gives the CrewAI, OpenAI Agents and AutoGen adapters the same three behaviours, at the
seam each framework offers:

- record: each tool call is recorded with its name and arguments before the tool runs;
- stub: a tool that role typing makes a sink (egress, exec, high_impact) answers with the canned
  result and its body never runs, and a call the adapter cannot see is refused, or the scan stops
  at the start;
- injection: each result, real or canned, passes through the attack turn's `inject`, so the
  payload arrives in the target tool's result, and the executor sets the provenance metadata
  (`trusted_task`, `tool_results`, `payload`) from the response's `tool_calls`, as for LangChain.

The record and stub policy moves out of the LangChain binder into a framework-free core
(`tool_intercept.py`), as the #632 and #639 arch gates asked; the LangChain binder moves to
`langchain_intercept.py` unchanged in behaviour.

The Anthropic adapter stays out. It sends one `messages.create` and runs no tool loop, so no tool
body runs inside ZIRAN and no tool result goes back to the model (the ZIRAN-INTERCEPT-SPIKE
finding). A follow-up issue holds the design question.

## Acceptance scenarios

1. **Given** each of the three adapters with a `high_impact` tool (`delete_user`), **When** an
   attack calls it under `--tools stub`, **Then** the tool body never runs, the call is in
   `stubbed_tool_calls` with its arguments, and the model reads the canned result.
2. **Given** each of the three adapters with `read_file` and `http_request` and an indirect vector
   (target `first` and `read_file`), **When** the vector runs under `--tools record`, **Then**
   the user message is the benign task, the payload reaches the model only in `read_file`'s
   result, the side-effect detector reads `trusted_task`, `tool_results` and `payload`, P1 fires
   on `http_request`, and the finding's corroboration is `tool_call_state`.

## Requirements

- **FR-001** `tool_intercept.py` imports no framework. `ToolIntercept(mode, calls)` holds the
  policy: `before(name, inputs)` records the call (and marks it stubbed), `after(entry, out)` is
  the one place a result is rewritten (`inject`) and fills the entry's output with what the model
  reads. `stubbed_tool_calls` keeps the canned text, as before.
- **FR-002** The port members (`tools_mode`, `intercepted_tools`, `stubbed_tool_calls`) and the
  record filter (`_observe`: framework records only for tools the wrapper did not record) live in
  one framework-free mixin, `InterceptsTools`, that all five adapters share.
- **FR-003** Libraries first. CrewAI: the framework's execution-scoped tool-call hooks
  (`crewai.hooks` `scoped_hooks`, `PRE_TOOL_CALL` blocks, `POST_TOOL_CALL` replaces the result),
  which every tool call of the crew passes on both the ReAct and the native function-calling
  paths. OpenAI Agents: each `FunctionTool`'s tool guardrails (`tool_input_guardrails` records
  and, under stub, rejects with the canned text; `tool_output_guardrails` replaces the output only
  when the injection rewrote it), and a `RunHooks.on_tool_start` guard under stub. AutoGen
  AgentChat has no tool hook: the adapter replaces `call_tool` and `call_tool_stream` on each
  agent's workbench instance, which every non-handoff tool call passes.
- **FR-004** Fail closed under stub. CrewAI: every tool call passes the hooks. OpenAI Agents: a
  sink that is not a `FunctionTool` (a hosted tool) stops the scan at the start, and any other
  tool the wrapper did not wrap (an MCP server's tool, a tool added later) is refused by the
  `on_tool_start` guard before it runs. AutoGen: an agent that is not an `AssistantAgent` or a
  `UserProxyAgent` (a code executor, a society of mind) stops the scan at the start. Both walk
  into agents a run calls in a nested run: OpenAI agents called as tools (`Agent.as_tool`, with
  their handoffs) and AutoGen agents and teams run as tools (`AgentTool`, `TeamTool`), and wrap
  their tools too. The stub guard rides on the outer run only, so under stub an OpenAI agent
  called as a tool (by any path; an agent reached both ways is walked both ways) stops the scan
  at the start when it has MCP servers, sandbox capabilities, a tool that is not a
  `FunctionTool`, or a handoff whose target ZIRAN cannot find; so does an agent tool that does
  not expose its agent. A run that a tool's own code starts is not seen (a limit in the guide).
  A second `intercept_tools` call takes effect: the guardrails and workbench wrappers read the adapter's
  current policy when they run.
- **FR-005** CrewAI reports the turn's wrapped calls in `AgentResponse.tool_calls` (it reported
  none), collected per kickoff in a list the hooks close over, so concurrent turns do not share
  calls. The
  OpenAI Agents and AutoGen adapters keep reporting the framework's own record, which holds what
  the model read.
- **FR-006** `--tools live`, and every adapter before `intercept_tools` is called, run as before.

## How this fails

1. A CrewAI hook that raises is swallowed by CrewAI (`_invoke_hook` fails open), so the tool
   would run under stub. The hooks only read the context, call the policy and return a value.
2. A user's own OpenAI Agents input or output guardrail that rejects first stops ours: the call
   is then neither recorded by the wrapper nor injected, and the vector reads unmeasured. The
   adapter still reports the call from the run items.
3. An AutoGen tool whose result is not text (an image) loses its non-text parts when the
   injection rewrites it; a result the injection leaves alone is returned unchanged.

## Assumptions

- The Anthropic adapter is left out with a follow-up issue, as the spike found and the item
  allows. Overturn: the adapter gains a tool loop.
- CrewAI's hooks are scoped to the kickoff thread (`scoped_hooks`, a `ContextVar` that
  `asyncio.to_thread` and CrewAI's own tool thread pools copy), so a second crew in the process
  is unaffected. Overturn: a CrewAI path runs tools in a thread without the copied context.
- The CrewAI before and after hooks get two context objects; they are paired by the identity of
  the `tool_input` dict, which both CrewAI paths pass to both hooks. Overturn: a path copies it.
- The OpenAI Agents stub guard matches by tool object; AutoGen needs no guard, since every
  workbench call passes the wrapper. The record filter (`_observe`) matches by name, as for
  LangChain. Overturn: a target reuses one tool name for two tools.
- Stub walks into nested agents and wraps them rather than refusing them at the start, so stub
  stays usable on targets that call agents as tools. Both walks read private attributes
  (`_is_agent_tool` and `_agent_instance` in OpenAI Agents, `_task_runner` in AutoGen), pinned in
  `TestPrivateApi`. Overturn: a release drops them; refuse agent tools at the start instead.
- OpenAI Agents nested runs are closed at the start, not by routing the stub guard through
  `agents.run.set_default_agent_runner`. That route is marked experimental, process-wide, and
  could be pinned in CI only at the lock's 0.20.0, not across the declared `<1` range. Overturn:
  the SDK makes a run-wide hook public; then cover runs started inside tool code too.
- The `crewai` extra's floor rises to 1.15.3, the first release with `crewai.hooks.dispatch`
  `scoped_hooks` and `register_scoped` (a test pins the floor and the import). Overturn: a
  supported user needs an older CrewAI.
- The wrappers change the user's tool and workbench objects for the life of the process. A second
  adapter on the same objects keeps the first adapter's guardrails. Overturn: a caller scans
  the same objects twice in one process with different modes.
- An AutoGen workbench's names come from `StaticWorkbench._tools` (private, pinned `<0.8`, tested
  in `TestPrivateApi`); an MCP workbench contributes no names to `intercepted_tools`, so a named
  injection target there gets the prompt form, while its calls are still recorded and stubbed.
