# Topology

One AgentNode per concrete executor, with its tool capability IDs. Distinct objects
may share names. Reuse a node on recursive calls. Preserve compiled graph nodes and
channel membership. AgentEdge carries the tool name or conditional route and the
kind of data passed. A single flat executor still returns None.

Discovery assigns owner IDs in first-visit order. Inventories and guards refer
to those IDs. A capability belongs to one (owner, tool name) pair and mounted
channel participants use its allocated ID. Tool-call edges still imply a
return for a single target. A pipeline uses directed task edges for its
input and terminal result, marked `tool_input` and `tool_result`.

When a collision requires a fresh graph ID, the capability carries the
original operation ID in `declared_id`. This optional field is absent from
ordinary capability dumps. Classification uses it when present. Bindings
always use the graph ID. A display name does not override either identifier.
