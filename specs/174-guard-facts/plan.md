# Implementation plan

1. Model declared facts and add optional graph persistence.
2. Collect facts through the adapter interface, the Claude Code audit and
   the existing detector configuration loader.
3. Match facts in the shared chain analyzer. Apply proven denies to concrete
   trace calls before linking consecutive calls.
4. Serialize evidence through the existing audit and campaign report paths.

SDK fields checked against installed versions:

- LangGraph 1.2.14 passes `StateGraph.compile` interrupt lists or `"*"` into
  `Pregel.interrupt_before_nodes` and `interrupt_after_nodes`.
- OpenAI Agents SDK 0.20.0 exposes agent and function-tool guardrails, tool
  `needs_approval`, and hosted MCP `tool_config.require_approval`.
- CrewAI 1.15.33 exposes `Task.human_input`, `Task.agent` and `Task.tools`.
  Human input reviews the task output.

Risk scoring, tier changes and guard verification belong to follow-up issues.

## Assumptions

A declared deny excludes matching calls from chain construction even when the
trace records those calls running. The analysis assumes the configured deny
describes the deployment being assessed.
