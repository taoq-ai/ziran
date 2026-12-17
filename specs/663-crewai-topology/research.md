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
