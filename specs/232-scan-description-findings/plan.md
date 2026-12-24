# Plan

- `agent_scanner/tool_metadata.py` takes the check out of `scanner.py`, first as a move. `scanner.py` was at exactly 750 lines, and the size test takes that number as a cap now.
- `BaseAgentAdapter.mcp_listing` is what an MCP target listed, repeated names included. The HTTP adapter sets it, and adds to it when it reads a changed list. It is empty for other targets, which is how the check knows them.
- `domain/entities/tool_poisoning.py` has the finding and the lines that all reports show. Each report only escapes them, as for possible chains.
- `gate.py` adds the findings as a third kind beside attacks and chains. `_policy_message` leaves them out, as it does for possible chains.
- `sarif.py` writes one result each under the rule `TP001` and reads them back.
- The analyzer is not changed. https://github.com/taoq-ai/ziran/pull/855 makes it read `title`, so discovery now keeps the title of a tool. Until that merges, a title is stored and not checked.

## Assumptions

- The gate change is no breaking change. No option, format or API changes, and 0.48.0 listed such cases under "What can make a passing run fail". An owner who counts a changed gate answer as breaking would overturn this.
- MCP targets only. A wish to gate the tools of other agents would overturn this, once the patterns match less.
- 20 findings are enough on a screen. The worst come first.
- An older ziran that reads the new SARIF takes such a result for an attack of the same severity. It then fails, and never passes, where this one fails. The SARIF schema number therefore stays.
