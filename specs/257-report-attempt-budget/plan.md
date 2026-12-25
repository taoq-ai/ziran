# Plan

- `ziran/domain/attempt_scope.py`: `Attempt.allowed` and `allow_queries`, beside the query meter. Each
  executor calls it once: single, tactic, carrier, PAIR, campaign and direct MCP calls.
- `ziran/application/attacks/campaign.py`: the most calls of a live crescendo and of a TAP tree. The chain
  scheduler's `max_queries` uses the same function for TAP.
- `ziran/application/agent_scanner/effort.py`: the two evidence entries. `composite.py` multiplies the
  allowed number by its products, and `conversation.py` drops both entries from results that are no finding.
- `ziran/application/agent_scanner/attempt_view.py`: the words, the order and the SARIF properties.
  `trial_label` moves here from `reports.py`, because SARIF needs it too.
- `ziran/interfaces/cli/` (`main.py`, `reports.py`, `html_report.py`) and `sarif.py` show them.
- `tests/unit/test_attempt_budget.py`: two scans through the real command, each bound against the longest
  run, the rule, older and crafted files, and SARIF before and after.

No option and no dependency is added.
