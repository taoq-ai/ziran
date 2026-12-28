# Plan

| File | Change |
|---|---|
| `ziran/application/knowledge_graph/chain_analyzer.py` | `_bind_owners` groups the owner pairs, `_named_groups` gives each its scope |
| `ziran/domain/entities/capability.py`, read by `chain_flag.py`, `attempt_view.py` and `marker_replay.py` | the star in a scope: written by `scope_of`, read by `scope_owners`, kept by `chain_key` |
| `ziran/interfaces/cli/main.py`, `ziran/application/static_analysis/analyzer.py` and `python_agent_audit.py` | the names of the Python agents, and the operator's file in an audit without Claude Code definitions |
| `ziran/application/knowledge_graph/guards.py` | `unknown_agents`, one warning per agent |
| `ziran/application/agent_scanner/structure_import.py` | the approval guard after the topology, escaped and with its owner; the warning of a scan |
| `ziran/application/static_analysis/claude_code_audit.py`, `ziran/application/trace_analysis/analyzer_service.py`, `ziran/interfaces/cli/analyze_traces.py` | the warning of an audit and of a trace analysis |
| `ziran/domain/entities/ci.py` | `left_out`, the text that the chain search and `ziran ci` share |

## Assumptions

- The status keeps the reason `endpoint_cap` with `dropped` 0, and the text is derived from both, because the reason is documented and stored. A reader that needs its own reason would overturn this.
- A guard for an agent that is absent from one trace export warns on every run. Operators who share one file between targets and find that noisy would overturn this.

Rollback: revert the pull request. No stored format changes. Suppressions saved for a grouped finding stop matching.
