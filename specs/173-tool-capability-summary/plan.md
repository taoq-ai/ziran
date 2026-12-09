# Implementation plan

Normalize the capability schema at the domain boundary and preserve MCP output and annotations. Cache deterministic summaries by metadata fingerprint. Store summaries as graph analysis state and rebuild them from checkpoint capabilities. Reuse name, scope and alias rules for compatibility. Mask property names when rendering evidence in typed reports. Use the existing opt-in model for scan and trace reporting.

## Assumptions

- Typed chain pairing and network companions are evaluated within each agent's tool scope.
- Trace findings require the first source call to precede the last sink call. Inventory names with multiple capability IDs supply no metadata to trace calls.
- Typed scan findings can reach graph vulnerabilities, SARIF and CI gates. Typed analysis also uses schema evidence in trifecta legs and blast radius.
- Shared role and alias rules live in the domain so capability models and adapters can use them directly. The original application imports are compatibility exports.
