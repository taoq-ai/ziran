# Decisions and assumptions

- AgentChat 0.7.5 stores runners and rosters privately. Revisit when public accessors
  appear. StaticWorkbench exposes local schemas. McpWorkbench lists on an existing
  session when its actor is present. Recheck that guard if the SDK changes startup.
  Keep unavailable inventories unresolved, or partial alongside known tools.
- One object represents one owner across teams. Change this if AutoGen starts cloning
  participants per team. Team identity preserves parallel declarations that comparing
  edges would collapse.
- A selector sees replies. A nested result or synthesized answer can be a subset.
  Revisit if the SDK guarantees full history. Keep existing unqualified turns at
  their current chain strength unless fixture expectations change.
- GraphFlow stores conditions and activation groups. Revisit if routing moves to live
  manager state. A source filter describes message access independently of activation.
