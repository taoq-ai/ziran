# Plan

- `static_analysis/audit_judge.py`: `JudgeAnswer.said` gives the word of a reply, also of a yes with a bad quote. `_state` counts votes. `_held` gives each left-out pair its reason and checks hooks with `guard_matches`. The finding holds the counts.
- `infrastructure/config/claude_code_guards.py`: `_matched` reads a matcher as Claude Code does, for the settings and for a definition. `frontmatter_hooks` keeps the first hook on each shell. `in_plugin` moves here from the routes, so that both use one rule.
- `infrastructure/config/claude_code_plugin.py` and `domain/entities/claude_code.py`: a definition keeps its own PreToolUse hooks.
- `domain/tool_roles.py`: `has_network_tool` no longer counts an `mcp__` tool. Its only caller is `code_egress`.
- `knowledge_graph/chain_evidence.py`: `resolve_roles` gives `WebSearch` a possible egress. `code_egress` keeps the tool's own proof of a way out when nothing beside it supports one, and `chain_analyzer.py` does the same for a row of the pattern table.
- `interfaces/cli/main.py`: the counts of a finding, one line for each reason, the help text.
- Docs: CLI reference, tool chains, two migration pages, changelog, decision 0007.

## Constitution check

The layers stay as they are: the domain holds the entities, the loader fills them and the use case reads them. No dependency, option or prompt is added. The report rows stay Pydantic models. Tests use a fake client.
