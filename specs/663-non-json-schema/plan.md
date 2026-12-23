# Plan

Validate each direction at capability and record construction. Look only at the type of an unsupported object, so that no encoder reads its attributes. Accept the value types that Pydantic writes in an `Any` field, and give the encoder the summary's default. Bound expanded UTF-8 bytes. Check Pydantic serialization at the depth of the report (`REPORT_NESTING`). Preserve raw readable declarations and their fingerprints. Persist inventories and their records with graph state, no deeper than a node holds a schema, and carry unreadable flags into trace records.

## Assumptions

- A record without a graph node (an inventory-only tool) uses the same depth limit as a node: 252 nested containers. Before this change such a record could hold 256. One limit keeps one check. A tool that needs the last four levels would overturn this.
- Each graph state repeats the inventories, which grows a report with many tools. The gates measured 162 kB to 307 kB for 100 tools with 12 fields each. A size complaint would overturn this.
