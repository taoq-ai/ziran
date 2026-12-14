# Adapter tool inventory

Discovery and trace analysis report each known tool's source, description and schema in the shared inventory. Probe and trace inventories are partial. MCP discovery retains input and output schemas and annotations without serializing server configuration.

Live HTTP MCP inventories include server capability declarations, resources, resource
templates and prompt arguments. The four list methods follow cursors up to 100 pages each.
Page failures, repeated cursors and exhausted page limits record partial coverage.
A server declaring list changes is marked changeable. Notifications received during the
scan trigger a bounded refresh and mark the reported inventory changed.
