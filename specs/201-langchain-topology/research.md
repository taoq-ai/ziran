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
- shortcut: Tool IDs remain name-based across owners. Revisit if the domain
  adds owner-scoped capability IDs or fixtures require distinct same-name tools.
