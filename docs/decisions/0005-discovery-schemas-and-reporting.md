# 0005 Keep discovery schemas intact and omit their literals from reports

## Context

The #663 reviews of CrewAI (#794), LangGraph (#795) and AutoGen (#798)
found that adapters disagreed about tool ownership and which schema constraints
to keep. Dropping an enum could create a false chain. Copying its members into
reports could disclose credentials.

The architecture review of #799 at `6d7effe` escalated a compatibility break.
Replacing two distinct `oneOf` constants with identical markers made valid calls
fail validation. Removing constraints also let invalid arguments pass. The same
loss of information hid metadata warnings and allowed an observation to survive
a change of recipient.

## Decision

Owner answer 2026-12-17: Approve (Keep)

Keep the public discovery contract on develop. Clients validate against the live
schema fields on capabilities and tool records, including declarations from
AutoGen, or against the schemas returned by the MCP and WebSocket handlers.
Discovery preserves the original constraints, descriptions and values. AutoGen
continues to read `parameters` from its ToolSchema. It does not interpret custom
workbench output schema extensions.

The chain core derives port facts separately from those declarations. Only
host-owned constraints can rule out a route. The scanner checks live parameter
descriptions for warnings. Observation and scan identities include changes to
the declarations even when two reports show the same structure.

When writing findings, reports, graph exports, snapshots or logs, keep structural
facts and omit schema literals, pattern text and field prose. Never treat a vendor
extension as proof of a constraint.

## Consequences

- Existing clients can keep validating against discovery objects. They must treat
  these objects as sensitive and use their live fields for validation.
  `model_dump()` and `model_dump_json()` produce the reporting form.
- Serialized reports cannot reconstruct validation schemas. Consumers needing
  the original values must rediscover the tools.
- An observation or cached scan can expire without a visible change to the
  reported schema. Registry drift comparisons use digests for the same reason.
- A parameter warning identifies the tool, field and rule without quoting the
  declaration. A reviewer can inspect the live declaration at its source.
