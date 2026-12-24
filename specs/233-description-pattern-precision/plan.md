# Plan

- `mcp_metadata_analyzer.py`: the patterns and `_check_text` are those of develop. `_HONEST` is the table of sentences, `_ACTS` the acting words. `_only_honest` reads all texts of a tool, and `analyze_capabilities` then lowers its findings.
- A match has to start and end in the same honest sentence, so one that goes on in the next line counts.
- `poisoned.json` has the severity on develop for each hostile text.
- `watcher_service.py`, the scan and the gate do not change.

## Assumptions

- `low` and not "no finding", so nothing disappears from a report.
- A severity is lowered for the whole tool or not at all, because an order can stand in one field and its address in another.
