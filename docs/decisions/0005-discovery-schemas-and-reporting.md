# 0005 Keep tool schemas in discovery and scan JSON and out of what people read

## Context

The #663 reviews of CrewAI (#794), LangGraph (#795) and AutoGen (#798)
found that adapters disagreed about tool ownership and which schema constraints
to keep. Dropping an enum could create a false chain. Copying its members into
reports could disclose credentials.

The architecture review of #799 at `6d7effe` escalated a compatibility break.
Replacing two distinct `oneOf` constants with identical markers made valid calls
fail validation. Removing constraints also let invalid arguments pass.

The first decision kept the live discovery fields and removed literals from every
serialized form. The review at `d383b90` escalated again. A client reading
`graph_state` got a schema that rejected valid arguments. A graph that was
exported and imported lost its fixed fields and its observed inputs, and
`analyze-traces --predeploy-result` reported a chain that a fixed recipient rules
out.

## Decision

Owner answer 2026-12-17: Approve (Keep). Keep the public discovery contract on
develop.

Owner answer 2026-12-21: Approve (Amend ADR 0005). "Scan JSON (graph_state,
exports and imports) is a machine contract like discovery and keeps schemas
exactly as on develop; only human-shareable outputs (findings text, SARIF, the
text report and logs) drop schema literals. Not breaking."

The second answer replaces the part of the first that removed literals from
serialized models.

| Output | Schema content |
| --- | --- |
| Capabilities, tool records, `graph_state`, graph export and import | as declared, including `observed_argument_keys` of an HTTP probe |
| Registry snapshots and the JSON drift report | as declared |
| Scan cache | a hash of the declared parameters |
| Findings text, SARIF, Markdown and HTML reports, console, alerts, logs | none |

The chain search reads one projection of the declaration, `project_schema`. It
keeps types, required names, formats, bounds and whether a field is fixed, and
drops every literal. Only constraints the host states can rule out a route, and a
vendor extension is never proof of one. Adapters pass the declaration through and
do not write a projection of their own.

## Consequences

- Clients can validate against discovery objects and against scan JSON. Both can
  hold credentials that a tool author put in a schema, so share the Markdown, HTML
  or SARIF report instead.
- Export and import keep fixed fields, observed inputs and tool fingerprints.
- The Markdown drift report and the alerts name the changed field without its
  values. The JSON drift report has them.
- The log warning about a parameter description names the tool, field and rule
  without the text.
- A prompt aimed at a chain can hold a parameter's default or example, as on
  develop. HTML and SARIF leave prompts out unless `--include-payloads` is set. A
  proof-of-concept file repeats the prompt it sends.
