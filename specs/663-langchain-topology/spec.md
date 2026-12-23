# LangChain hand-offs

Active. Extends spec 181 for #663. Compiled graphs follow `specs/663-langgraph-topology`.

1. An executor tool that is another executor's bound method, or a LangChain SDK conversion of
   one, links the two with the tool's name. This also holds after a scan has wrapped the tools.
   A direct result bypasses the caller's model.
2. A compiled graph loaded through LangChain gives what the LangGraph adapter gives. A graph
   used as a tool or a step keeps its nodes, tools and channels under its own mount path. It is
   entered at its start nodes and returns from its exits.
3. A runnable sequence passes each step's output to the next agent, and its last step returns the
   result. Branches and joins keep their alternatives. Parallel peers never hand off to each
   other. A fallback receives the retry input.
4. Discovery runs no tool, no predicate and no overridden method of a nested agent. It does not
   call a schema's title, `json_schema_extra` or JSON schema hooks. A schema that needs one, or
   that Pydantic has not built yet, is unreadable. Rendering a field's default can still run user
   code, as before this spec: a nested model's custom serializer or an enum's overridden `value`.
5. A repeated display name, tool name or channel key never merges two owners. An injected
   argument, an approval or an interrupt guards its own owner's tool only, by its literal name
   and by the argument name the model sees.
6. When an executor lists two tools with one name, only the last one exists, as in LangChain.
7. Recursive tools and shared compositions are read once per object, without Python recursion.
8. A single executor without hand-offs stays flat, and its existing findings do not change.
