# Plan

- `watcher_service.py`: `_metadata_findings` takes the stored entries too and checks the others. It runs in every run, with no stored entries on a first registration. It passes only the fields of an MCP tool, so `id` is no longer read and its length limit goes.
- `_most_suspicious` goes. `_new_or_changed` keeps the order in which the entries appear last, so the last one is the one to show.
- `mcp_metadata_analyzer.py`: one loop over all texts of a tool, with both titles. `_text` gives the text of any value. `_NOT_A_LABEL` decides whether the exfiltration pattern counts in a title. An `inputSchema` is no longer searched for a schema inside it.
- `DriftFinding` gets `pattern`, which is not in the report, for the fingerprint. The message holds the pattern too, but also advice whose wording may change.

## Assumptions

- A changed tool is checked in full. Many honest tools with a known finding that change often would overturn this.
- A new kind of finding for a changed title is not needed. A need to follow every title would overturn this.
- An existing poisoning issue may be filed once more. Many such issues in one repository would overturn this.
- Honest descriptions rarely change the text around a match in every run. Each such change files a new issue, and many of them would overturn this.
