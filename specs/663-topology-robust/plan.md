# Implementation plan for feat/663-topology-robust

Python 3.11+, in-memory discovery. No new dependency, storage or public option.

`openai_agents_adapter.py`: `_walk` visits agents by object identity and returns each one with
its node ID and the IDs its links lead to. Capabilities, guards and structure all read that
list. A shared name gets `#n` in visit order, and no number takes a declared name. This is the
rule `autogen_topology.py` applies, with the agent's name kept in the ID. An inventory is keyed
by name when the name is unique, as before, and by node ID otherwise. `_links` treats a tool
with `_is_codex_tool` as its own target.

A tool that an agent with a shared name holds gets its guards per owner, on every agent that
holds it. The other guards name no agent, as before.

`structure_import.py`: `record_listing` records a failed capability listing by the rule of
`ResultBuilder.refresh_inventory`: earlier inventories stay as partial. A later success clears it.
In the same module, `import_structure` warns about links with a missing end. `scanner.py` is at
its 750-line cap (spec 050, FR-009), so it only calls the helper.

`chain_analyzer.py`: the finding for an incomplete inventory finds its owner with
`owner_of_inventory`, as the flow view does. A Codex worker can no longer stand in for an agent
of the same name.

`trifecta.py`: the delegated walk follows the links at or above `INFERRED_BELOW` first, and the
weaker ones only when those do not cover the legs. The chain then carries `low_confidence_edge`.

`autogen_adapter.py` and `autogen_topology.py`: the existing warning names the agent and covers
an unreadable workbench. An unreadable extension tool list is a gap for that agent only.

Assumptions:

- Every agent with a shared name gets a number, the first one too. A guard or a stored result
  under the plain ID would otherwise point at one of them by accident.
- An ambiguous unresolved handoff may reach any agent of its name. It used to take the first one
  found, as a certain link.
