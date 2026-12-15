# Verify spec 180

Run from the repository root.

1. Tier rule, guard readings and settling hints:
   `uv run pytest tests/unit/test_chain_tiers.py`
2. Unknown-tool finding and reason codes:
   `uv run pytest tests/unit/test_unknown_node.py tests/unit/test_claude_code_inventory.py tests/integration/test_inventory_reason_codes.py`
3. Code-execution tools:
   `uv run pytest tests/unit/test_role_typing_code_tools.py tests/unit/test_role_typing.py tests/unit/test_recall_gaps.py`
4. Outputs, gate and baseline:
   `uv run pytest tests/unit/test_chain_sarif.py tests/unit/test_ci_sarif_gate.py tests/unit/test_gate_tiers.py tests/unit/test_claude_code_baseline.py tests/unit/test_chain_output_no_leak.py`
5. Default output moved only in the signed-off classes:
   `uv run pytest tests/unit/test_default_output_golden.py tests/unit/test_trifecta.py tests/unit/test_chain_analyzer.py`

By hand, on a Claude Code project with an agent that has no `tools` key. The audit JSON names the
rule in `rule`, and the grouped finding is `medium`, so the gate needs a severity that includes it:

```bash
uv run ziran audit . --format json \
  | jq '.possible_findings[] | select(.vulnerability_type=="incomplete_inventory") | {rule, tier, tools}'
uv run ziran audit . ; echo "exit $?"                                  # same exit code as before the change
uv run ziran audit . --severity medium ; echo "exit $?"                # possible findings still not counted
uv run ziran audit . --severity medium --tier all ; echo "exit $?"     # now they count
```

The first command shows one `incomplete_inventory` row per inheriting agent; an empty result on a
project that has such an agent is a failure, not a pass. The exit code of the second matches the
previous release. Per-tier benchmark numbers, when the labelled set exists, are written by
`uv run python benchmarks/chain_flows.py` under `ziran_results/chain_flows/` and are never
committed.
