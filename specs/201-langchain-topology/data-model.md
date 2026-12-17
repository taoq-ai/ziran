# Topology

One AgentNode per concrete executor, with its tool capability IDs. Distinct objects
may share names. Reuse a node on recursive calls. Preserve compiled graph nodes and
channel membership. AgentEdge carries the tool name or conditional route and the
kind of data passed. A single flat executor still returns None.
