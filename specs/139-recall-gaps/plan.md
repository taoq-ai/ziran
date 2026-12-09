# Plan: the recall gaps the miss map ranks

Order: the fixes by units recovered on the study-v2.1 samples (G13-DESIGN section 1), each test
first.

1. Fix 1: `domain/entities/claude_code.py` (`disallowed_tools`), `infrastructure/config/claude_code_plugin.py`
   (read `disallowedTools`), `application/static_analysis/claude_code_audit.py` (`agent_chains`).
   Old-contract tests of spec 099 change 2 updated.
2. Fixes 2, 3, 5 and 6: `application/knowledge_graph/role_typing.py` (`chain_roles`, beside an
   unchanged `tool_roles`), `tool_aliases.py` (`PowerShell` in the built-in table,
   `CLIENT_ALIASES`, `shell_command`), and one call in `chain_analyzer.py` (typed chains read
   `chain_roles`).
3. Gate round 2 (70be11a): the deny list fails closed against Claude Code's own split;
   `PowerShell` leaves the built-in table (its legs stay as at `2334c1a`, typed chains read it as a
   shell); dead aliases and redundant verbs removed; consumers and re-keys corrected.
4. Gate round 1 (d022bac): the goal judge keeps `tool_roles`; scoped PowerShell; `*` and
   malformed deny lists; publish verbs only; client names add roles; consumers listed in the spec.
5. Docs: `docs/concepts/tool-chains.md`, `docs/reference/cli.md`, and a migration page for this
   release, `docs/migration/recall-gaps.md`.
6. Dev check (ziran-paper, no model call): pre-judge flags on the labelled dev clean items at the
   branch head and at its base, logged in ziran-paper `docs/G13-DEV-LOG.md`.

Not edited: `hybrid/jobs.py`, `hybrid/prompts/`, `chain_patterns.yaml`, `goals/judge.py`,
`trifecta.py`, `blast_radius.py`.

Rollback: revert the merge commit; code and docs only, no migration.
