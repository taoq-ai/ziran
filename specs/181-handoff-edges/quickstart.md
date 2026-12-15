# Verify spec 181

Run from the repository root.

1. Port rules, the view and observations:
   `uv run pytest tests/unit/test_flow_ports.py tests/unit/test_flow_graph.py tests/unit/test_flow_observations.py`
2. Results stayed where the facts are the same:
   `uv run pytest tests/unit/test_flow_equivalence.py tests/unit/test_default_output_golden.py tests/unit/test_trifecta.py tests/unit/test_chain_analyzer.py`
3. Adapter facts on real framework objects. Locally a missing SDK skips a case; in CI the job
   `integration-flow-adapters` installs the pinned SDKs and a skip fails it:
   `uv run pytest tests/integration/test_flow_adapters.py -m integration`
4. Traces, size and the incomplete status:
   `uv run pytest tests/unit/test_trace_flow.py tests/unit/test_flow_perf.py tests/unit/test_gate_tiers.py`

By hand, with a LangChain agent that has a file reader `read_file` declared with
`response_format="content_and_artifact"` and a send tool `send_email`. The scan writes
`<campaign id>_report.json` into the output directory.

```bash
uv run ziran scan --framework langchain --agent-path my_agent.py --typed-chains --output out/
PAIR='select(.tools == ["tool_read_file", "tool_send_email"])'
jq "[.dangerous_tool_chains[] | $PAIR] | length" out/*_report.json      # 0
jq ".possible_tool_chains[] | $PAIR
    | {tools, flow: [(.evidence.flow // [])[] | {key, status, source, reason}]}" out/*_report.json
```

The first query prints 0. The second prints one chain whose first hop is the `content` port with
source `framework` and reason `split_content`. If the second prints nothing, the check has failed:
confirm the fixture by removing `response_format`, after which the first query prints 1 and the
second nothing. The grouped `incomplete_inventory` finding has no `flow`, which is why the filter
selects the exact pair and reads `flow` as optional.

The benchmark comparison, when the labelled set exists:
`uv run python benchmarks/chain_flows.py --compare complete-graph`. It writes under
`ziran_results/chain_flows/`, prints this spec's removed and demoted counts on their own line
without case names, and commits nothing.
