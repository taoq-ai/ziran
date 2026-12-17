# Verify spec 182

Run from the repository root.

1. Labels and policies:
   `uv run pytest tests/unit/test_flow_labels.py tests/unit/test_flow_policies.py`
2. The search, against exhaustive enumeration and the metamorphic checks:
   `uv run pytest tests/unit/test_flow_search.py tests/unit/test_flow_metamorphic.py`
3. Pattern classification against the reviewed snapshot, and bounded cycles:
   `uv run pytest tests/unit/test_chain_patterns.py tests/unit/test_chain_analyzer.py`
4. Speed and identity:
   `uv run pytest tests/unit/test_flow_perf.py tests/unit/test_chain_identity.py`
5. Unchanged pieces and the delta classes:
   `uv run pytest tests/unit/test_trifecta.py tests/unit/test_role_typing.py tests/unit/test_default_output_golden.py`
6. Nothing new leaks:
   `uv run pytest tests/unit/test_chain_output_no_leak.py`

By hand, on a Claude Code project whose agent has `Read` and `Bash(git push origin:*)`. The audit
JSON names the rule in `rule`.

```bash
uv run ziran audit . --format json \
  | jq '[.findings[], .possible_findings[] | select(.rule=="CC001") | .tools]'
uv run ziran audit . --format json | jq '.chain_assumptions'
```

The first query no longer lists `Read -> Bash(git push origin:*)` as exfiltration in either
list. The second shows one assumption of kind `own_remote` that names the scoped rule and the
agent file and line of its `tools` entry. An empty first result with an empty ledger means the
fixture is wrong, not that the check passed.

Change the rule to `Bash(curl:*)`. The shipped pattern table has no row for a file read followed
by a shell, so the flow is a role-typed one:

```bash
uv run ziran audit . --format json --typed-chains \
  | jq '.findings[] | select(.tools == ["Read", "Bash(curl:*)"]) | {tier, vulnerability_type}'
```

shows it, evidenced. Without `--typed-chains` it does not appear.

With `.ziran/detectors.yaml`:

```yaml
blast_radius:
  external:
    crm_update: false
    send_email: true
```

a LangChain agent with `read_customer`, `crm_update` and `send_email`, scanned with
`--typed-chains`, reports `read_customer -> send_email` and not `read_customer -> crm_update`, and
`chain_assumptions` holds an `internal_destination` entry for `crm_update`. Add
`tags: {read_customer: {data_class: secret}}` and the second flow appears, because a secret is
readable by the user only. Without `--typed-chains` neither row appears: the shipped table has no
`read_customer` row.
