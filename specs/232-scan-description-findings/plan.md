# Plan

- `agent_scanner/tool_metadata.py` takes the check out of `scanner.py`, first as a move. `scanner.py` was at exactly 750 lines, and the size test takes that number as a cap now.
- `BaseAgentAdapter.mcp_listing` is what an MCP target listed, repeated names included. The HTTP adapter sets it, and adds to it when it reads a changed list. It is empty for other targets, which is how the check knows them.
- `domain/entities/tool_poisoning.py` has the finding and the lines that all reports show. Each report only escapes them, as for possible chains.
- `gate.py` adds the findings as a third kind beside attacks and chains, and drops them when `count_tool_poisoning` is off, as it drops attacks below `min_corroboration`. `_policy_message` leaves them out, as it does for possible chains.
- `sarif.py` writes one result each under the rule `TP001` and reads them back.
- The analyzer is not changed. `mcp_listing` has the entries as the server sent them, because a capability has no `title` and drops a whole schema that holds a lone surrogate.
- The number of findings in the result ends at 1,000. One is up to about 700 bytes in the JSON and comes from as little as 40 bytes on the wire, and an answer can have 16 MiB.

## Assumptions

- The findings do not count by default, because many honest servers would fail. No release has shown them in a result, so no pipeline loses a check. A measurement on real servers would overturn this.
- A key in the gate config is the smallest switch, as `fail_on_goal_met` is. A wish to turn it on without a file would add an option.
- MCP targets only. A wish to see the tools of other agents would overturn this.
- 20 findings are enough on a screen. The worst come first.
- An older ziran that reads the new SARIF finds no severity where it looks and takes such a result for a `medium` attack, or refuses the file when it holds more results than the scan had attacks. It does not know `count_tool_poisoning`, so it can pass where this one fails with that switch. The SARIF schema number therefore stays.
