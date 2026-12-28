# CrewAI topology discovery

Active. Extends spec 181 FR-010 for #663.

1. For hierarchical tasks, expose the configured or implicit manager and both delegation
   tools. A worker's answer can reach another worker through the manager. An assigned task
   limits generated calls to its worker. An unassigned task allows the roster.
2. Expose a planner when enabled. Attribute task tools to the executor, respect explicit
   coworker targets and retain known links when another assignment cannot be resolved.
3. Represent each A2A client endpoint once as an opaque network peer with a possible
   request and reply. Never retain credentials, fetch a card or execute the crew.
4. Report compatible memory writers and readers as possible filtered transfers with a
   reason. Preserve existing sequential findings and the fallback for missing topology.
5. Keep each tool's declared schema in capabilities and inventories. A URL fixed by an enum
   or literal opens no exfiltration chain, and an unrestricted URL keeps its chain.
