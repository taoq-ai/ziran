# LangGraph topology discovery

Active. Extends specs 050 and 181 for #663.

A graph mounted as a node used to hide its tools, so a chain across two compiled workers went
unreported. Discovery reads the mounted graphs and adds their parts beside the existing output.
It never runs the graph.

1. When two mounted graphs both name internal nodes `model` and `tools`, their agent, tool and
   channel IDs must not collide. A tool in one child reaches a tool in the other only through
   the parent's routes. Root IDs are never rewritten.
2. When a supervisor routes to a worker that reads files and to a worker that sends email, the
   chain search reports the chain across the workers. It is a possible chain, because LangGraph
   edges declare no shared data.
3. A `node_error_handler_map` entry adds one conditional `failure_input` edge from the failing
   node to its handler. No reverse or success flow is claimed.
4. A concrete channel write links to each node that reads the channel without being triggered
   by it. A shared state schema alone links nothing.
5. An injected argument or an interrupt on a mounted tool guards that worker's tool only. A tool
   whose ID looks alike, at the root or in a sibling, keeps its own tier and carries no foreign
   guard on its chain or its hops. A guard on a root tool, or an interrupt on a mounted node
   that holds no tools, names no agent.
6. A child with no exit adds no outward route. A graph that mounts its own ancestor is not
   entered again.
7. Existing fixtures without mounted graphs keep their findings, and `tests/unit/test_trifecta.py`
   passes unchanged.
