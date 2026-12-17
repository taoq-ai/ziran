# LangChain hand-offs

Active. Extends spec 181 for #663.

1. An executor tool backed by another executor's bound method or a LangChain SDK
   conversion exposes the target and tool name. Direct returns bypass the parent model.
2. A compiled graph loaded through LangChain retains LangGraph discovery. A graph
   used as a child has its own nodes, tools and channels.
3. Declared runnable pipelines pass outputs to adjacent agent consumers. Branches
   and joins preserve alternatives. Parallel peers never delegate to each other.
   Fallbacks receive retry input.
4. Discovery runs no tools or predicates. Ordinary callables, models and parsers
   create no agents. Existing flat fixtures keep their chain findings.
5. A repeated display name, tool name or channel key cannot merge owners.
   Only the owning binding receives a framework guard. A composed tool returns
   from the final step. Metadata methods and getters are never delegation.
6. Traverse recursive tools and shared compositions once per object, without
   relying on Python recursion depth.
