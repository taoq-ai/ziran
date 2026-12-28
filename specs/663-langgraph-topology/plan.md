# Implementation plan for feat/663-langgraph-topology

Python 3.11+, LangGraph 1.x, in-memory adapter discovery in
`ziran/infrastructure/adapters/langgraph_adapter.py`. One walk over `get_subgraphs()` yields each
graph with its mount path. Capabilities, guards and structure all take their IDs from that walk.

A nested ID is the mount path and the name, percent-encoded and joined by `|`. It takes a `~`
suffix only when a root ID already holds it. Each nested ToolNode has its own inventory, keyed by
its agent ID. A guard on a nested tool sets `Guard.agent` to that ID, and the shared chain code
applies it to that owner only. Schemas pass through `AgentCapability` and
`ToolRecord.from_capability`.

Constitution check before and after design passes. The adapter returns existing typed domain
entities. No new dependency, storage, invocation or application change is needed.
Exercise the adapter offline and verify the spec 181 importer and chain search with pytest.

Assumptions:

- A child's channels stay separate from the parent's, even when the schemas share a key.
  Revisit if shared keys should merge.
- `ChannelWrite` is read from the private `langgraph.pregel._write`. A release that moves it
  raises an ImportError naming the cause. Revisit when LangGraph lists channel writes publicly.
