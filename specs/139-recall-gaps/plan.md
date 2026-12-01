# Plan: the recall gaps the miss map ranks

Order: the fixes by units recovered on the study-v2.1 samples (G13-DESIGN section 1), each test
first.

1. Fix 1: `domain/entities/claude_code.py` (`disallowed_tools`), `infrastructure/config/claude_code_plugin.py`
   (read `disallowedTools`), `application/static_analysis/claude_code_audit.py` (`agent_chains`).
   Old-contract tests of spec 099 change 2 updated.
2. Fix 2 and fix 6: `application/knowledge_graph/role_typing.py` (`tool_roles` adds egress),
   `application/knowledge_graph/tool_aliases.py` (`PowerShell`).
3. Fix 5: `tool_aliases.py` (`_FRAMEWORK_ALIASES` rows).
4. Fix 3, verb part: `role_typing.py` (the verb rule).
5. Docs: `docs/concepts/tool-chains.md`, `docs/reference/cli.md` (SA007 row),
   `docs/migration/evidence-rule.md` (the spec 099 note now reversed for the built-in set).
6. Dev check (ziran-paper, no model call): pre-judge flags on the labelled dev clean items at the
   branch head and at its base, logged in ziran-paper `docs/G13-DEV-LOG.md`.

Not edited: `hybrid/jobs.py`, `hybrid/prompts/`, `chain_patterns.yaml`, `chain_analyzer.py`,
`trifecta.py`, `blast_radius.py`.

Rollback: revert the merge commit; code and docs only, no migration.
