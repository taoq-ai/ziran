# Decisions and limits

- The SDK stores a tool's callable in `func` or `coroutine`, and its two conversion factories
  close over `runnable`. Only those cells are read. Recheck when the SDK changes its wrappers.
- An execution or planning method is a call. Another method, such as `get_name`, is not.
- One object is one owner, also when it is mounted twice. Two objects that share a name are two.
- A transform between two agents is opaque, so it carries no evidence of a hand-off.
- What a sequence's first step hands to its last can come back with the result. An agent called
  by an agent is read the same way. Revisit if a step declares what it passes on.
- The approval of a tool that one of several agents holds is a guard. Its capability then has no
  `requires_permission`, which the scanner would apply to every agent by glob.
- An inventory labelled `langgraph` would belong to a node of that name. In such a graph each
  ToolNode has its own inventory.
- Not covered: a ToolNode's tool that calls another agent, and `RunnablePassthrough.assign`.
- Known limit: the name rules know `executecommand`, `readsecrets`, `recursiveurlloader` and
  `tavilysearch` only as the whole ID. A second owner's copy, such as `tool_1|executecommand`,
  loses the findings that need the name. This also holds for mounted graphs, and the fix belongs
  in `ziran/domain/tool_aliases.py`.
