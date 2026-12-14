# Plan

Extend the part-one inventory with structured records. Populate them alongside existing capabilities, attach inventories to the knowledge graph and serialize them in campaign results. Prefer cached MCP manifests for in-process agents. Discovery supplies campaign target selection and chain analysis with the full tool set. Later MCP list pages and resource templates add capabilities, so scans of those servers can discover more chains and select more targets.

## Assumptions

- `AgentCapability` (#691) owns per-tool metadata. The inventory reads descriptions, input and output schemas, and annotations from the capability. Probe argument keys describe observations and are omitted from the inventory schema.
- Snapshot filenames escape `/` as `%2F`, `\` as `%5C`, and `%` as `%25`. Reads fall back to the old underscore-based names. Reverting the escaping makes escaped files invisible to the old reader, so `watch-registry` treats affected servers as first-seen once when no legacy snapshot exists.
- Snapshot loads require the stored `server_name` to match the requested server. Reverting this check lets a legacy filename collision, such as `a/b` and `a_b`, return another server's snapshot.
