# Decisions and limits

- The pinned SDK stores methods on func and coroutine. Both conversion factories
  close over runnable. Restrict closure reads to those factories. Recheck if SDK
  wrapper code changes. The local #793 branch has no LangChain recognizer.
- Spec 181 synthesizes a return for every tool_call. A direct tool sends only its
  input toward the child, so use a one-way task edge until the port models return
  routing separately.
- A declared sequence consumes the preceding output. Treat arbitrary intervening
  transforms as opaque. Revisit when they declare how they carry inputs.
- A fallback gets the original input. Revisit if the SDK passes the failed result.
- Repeated references to one executor share an owner. Distinct objects with the
  same name have separate node IDs. Revisit if the SDK creates independent
  contexts for each mount of one object.
- A graph exposes starts and terminal routes through its drawable edges. Use
  the native adapter's entry flags and the routes to `__end__`. Revisit if
  LangGraph exposes explicit output nodes separately.
- A tool name is unique within one owner. Revisit if the SDK allows two
  independently selectable tools with that name on one executor. Keep the
  first capability ID and reserve all literal IDs before assigning collisions.
- An execution or planning method represents a call. A metadata method such as
  get_name does not. Revisit when the SDK publishes additional entry points.
- The terminal step produces the result. Its input alone does not establish
  that an earlier step's data is returned. Revisit with explicit passthrough
  evidence. Direct tools still bypass the caller's model.
- The pinned SDK stores injection markers in Pydantic field metadata. Recheck
  this mapping if the SDK changes how it declares injected arguments. Leave
  schemas with custom rendering hooks opaque.
