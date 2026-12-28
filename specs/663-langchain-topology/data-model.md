# Identifiers and edges

| Item | ID |
|---|---|
| executor | `langchain:<n>`, in the order the walk meets it |
| node of a mounted graph | `langgraph:<n>\|<node>` |
| tool of the first executor, or of the only owner of its name | `tool_<name>` |
| any other tool | `tool_<n>\|<name>` |
| channel of a mounted graph | `<n>\|<key>` |

A call whose target is also what returns is one `tool_call` edge, which implies the way back. Any
other call has a `task_only` edge to each start and one from each exit, marked `tool_input` and
`tool_result`. A direct result has no edge back. A sequence step is a `task_only` edge marked
`output`, or `fallback_input` for a fallback.
