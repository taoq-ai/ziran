# Implementation plan for feat/663-langchain-topology

Python 3.11+, the `langchain` extra, in-memory discovery. The branch is stacked on
`feat/663-langgraph-topology`.

- `langchain_topology.py` walks runnables by identity with an explicit stack. It numbers the
  executors and compiled graphs it meets and records which owner hands off to which.
- `langgraph_adapter.py` keeps the only walk over mounted graphs. `LangGraphAdapter.mounted`
  runs it over several graphs, each under the owner number as its mount path. `describe` also
  returns each graph's start and exit nodes, which the hand-offs attach to.
- `langchain_tools.py` holds what both adapters read from a tool: capability, record, guards and
  the tool IDs per mount path.

Capabilities pass the declared schema through. A guard on one agent's tool sets `Guard.agent`,
and its tool ID is escaped, because the shared matcher reads globs. The files under
`ziran/application` and `ziran/domain` do not change.

Constitution check before and after design passes: no new dependency, storage or public option.

Tests: `tests/integration/test_langchain_topology.py`, `test_langchain_ownership.py` and
`test_langchain_static_reads.py`, on real SDK objects without a provider.
