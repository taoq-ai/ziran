# AutoGen topology discovery

Active. Extends specs 073 and 181 for #663.

1. When a caller delegates to agents or teams through tools, discovery must expose each
   advertised name, the task and return route, and the targets' capabilities. A missing
   runner keeps the local tool. Discovery must never start a workbench or run a callback.
2. A shared team keeps every incoming call, nested entry and reply. Each team's own
   turns and Swarm declarations appear once, including parallel turns from different teams.
   Cycles terminate and a 400-member ring takes linear work.
3. Selectors and Magentic-One receive participant replies. A society consumes its inner
   team's result through a partial boundary. GraphFlow keeps starts, branches and joins.
   Filters keep their visible identity and source restrictions.
4. Distinct local namesakes keep separate inventories and handoffs. Preserve existing
   unique names and fixture findings, including the trifecta suite.
