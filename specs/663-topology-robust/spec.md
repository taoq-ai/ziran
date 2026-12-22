# Topology robustness

Active. Extends specs 050, 072 and 181 for #663.

Some inputs still made discovery lose agents without saying so. Two OpenAI agents with one name
became one. One unreadable tool, or one failed capability listing, removed every hand-off.
Discovery now keeps what it can read and says what it could not. It never runs an agent.

1. Given two OpenAI agents with the same name, when `discover_structure` runs, then each keeps
   its own ID and chains do not merge them. Tools, inventories and guards follow the owner.
2. An OpenAI agent whose name is unique keeps the ID, tools, capabilities and findings it had.
   IDs are the same for each run on the same object graph and hold no memory address.
3. Two references to one agent object are one agent, and a cycle ends at an object already seen.
4. An unresolved handoff takes the agent of its name. When several share the name, it links to
   each with a confidence below `INFERRED_BELOW`, so its chains are possible. When none has it,
   it is a separate agent with an unresolved inventory. A delegated trifecta is evidenced when
   links at or above `INFERRED_BELOW` cover its legs, and possible when it needs a weaker one.
5. A tool with the SDK's Codex marker calls an opaque worker with an unresolved inventory. Two
   Codex tools are two workers. An agent of the same name keeps its ID and its inventory finding.
6. Given a capability discovery error on one participant, when the scan runs, then the other
   participants' hand-off edges remain. That participant's inventory is partial or unresolved,
   and a logged warning names it.
7. When capability discovery fails as a whole, the scan imports the structure beside one
   unresolved inventory, and the result carries a warning. Inventories from an earlier campaign
   of the same scanner stay, marked partial. The next listing that works clears the warning.
   Cancellation is not caught.
8. A hand-off link with a missing end is left out with a warning that names both ends.
9. No new warning holds the message of an exception. The log names its type, file and line.

Already on develop: distinct IDs for AutoGen (#798), CrewAI (#794) and LangGraph (#795),
discovery of `Agent.as_tool` (#793), and the AutoGen extension tool lists (#798).
