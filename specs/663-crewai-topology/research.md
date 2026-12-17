# CrewAI 1.15.33

`crew.py` selects the manager as executor and injects tools for the assigned worker
or roster. `crews/utils.py` uses task tools first. The SDK retains coworker objects on
the two agent tools. Identity distinguishes workers with duplicate roles.

Client configs carry an endpoint. Server declarations use a different field. Only local
object inspection is needed. The executor filters results before storing memories and
recall selects matches, so store identity alone cannot establish transfer.

CrewAI merges delegation tools by sanitized name. Match the SDK ask and delegate
classes, retain the name visible to the caller, and skip names replaced by injection.
Recheck this rule if CrewAI changes its merge or naming logic. Skip unnamed tools
because rendering a tool can disclose client credentials.

A common A2A endpoint gives no evidence that callers share a session. Treat remote
context transfer as possible until the SDK exposes session continuity.

Only Memory and bound MemoryScope or MemorySlice views have known scope semantics.
Recheck the private backing reference and writer rules if CrewAI changes its memory
types or adds batch writes to slices. Ignore unrecognised or malformed views.

CrewAI 1.15.33 selects the first exact match after sanitizing tool names
(`ToolUsage._select_tool`). Apply that rule separately to each effective list,
including a delegated worker's own tools. Revisit if SDK selection order changes.

Use scheme, host, port and path for local endpoint identity. Clients that differ
only in credentials, query or fragment share an opaque peer. Revisit if the SDK
exposes a separate stable routing identifier. Project the input schema once for
both consumers, excluding defaults, examples and headers that can hold secrets.

A scope's private root must agree with the path CrewAI normalized at construction.
Only an unset override inherits crew memory. If binding or scope metadata cannot
be validated, omit the memory route and keep independent task links.
