# Implementation Plan: spec 203, within-agent evidence for the typed exfiltration row

**Branch**: `spec/203-within-agent-precision` | **Date**: 2026-12-22 | **Spec**: [spec.md](spec.md)

## Summary

No rule ships. After three security rounds the remaining rule, a demotion for an open
`npx tsc` grant, cannot be made safe: a fail-closed form demotes nothing (spec.md, "The outcome
in our own words"). This branch therefore removes the rule's code, keeps the base's behaviour,
and leaves three things: the record in this folder, one regression test file, and one paragraph
in the shell-send migration page.

## Technical context

**Language/Version**: Python 3.11 to 3.13
**Dependencies**: none new
**Testing**: one unit test file on constructed agent definitions; no network, no private data
**Constraints**: audit output identical to the base, typed and untyped; no measurement from
labelled data in this repository while G-12 stands

## Constitution check

| Principle | How the plan meets it |
|---|---|
| I. Hexagonal | no source change |
| II. Type safety | the test file is typed; mypy strict on it |
| III. Tests | the test was written first and failed at `28938d9c` on every case the old rule demoted |
| IV. Async-first | no I/O |
| V. Extensibility | no new port |
| VI. Simplicity | the smallest outcome: delete the rule, pin the behaviour |

No violations.

## What the code does (the base, unchanged)

1. `chain_roles` gives a scoped shell the egress role when its command's first word is on the
   send-command list, `npx` among them. `code_egress` turns that into an evidenced `scope`
   proof, and `_policy_chains` builds the `typed_data_exfiltration` row from it.
2. A fully fixed scoped command has no free port, so it gets no exfiltration row.
3. An unscoped shell is a send beside a web or MCP tool (spec 167).

## Changes by path

| Path | Change |
|---|---|
| `ziran/application/knowledge_graph/chain_analyzer.py`, `chain_evidence.py`, `ziran/application/static_analysis/claude_code_audit.py` | restored to the merge base: `weak_send`, the `within_agent` keyword, the writer guard and the function move that made room for them are gone |
| `tests/unit/test_within_agent_evidence.py` | removed: it compared the rule on and off |
| `tests/unit/test_open_tsc_grant.py` | new, about 65 lines: seven open tsc grant forms beside thirteen sets of other tools keep the evidenced `Read -> shell` row; a fixed command has no row |
| `docs/migration/within-agent-evidence.md`, its `mkdocs.yml` entry, and the sentences added to `docs/concepts/tool-chains.md` and `docs/reference/cli.md` | removed: they described the rule |
| `docs/migration/shell-send.md` | one paragraph: why an `npx` grant stays a send when it names a local check, and that a fixed command has no row |
| `specs/203-within-agent-precision/` | rewritten as the record; `contracts/` removed because no output changes |

## Verification

- `git diff <merge base> -- ziran` is empty.
- `tests/unit/test_open_tsc_grant.py`: at `28938d9c`, before the removal, the cases without
  `Write` or `Edit` failed; after it, all pass.
- `tests/unit/test_recall_gaps.py` and `tests/unit/test_calibration_sizes.py` pass unchanged.
- ruff, `ruff --select S`, `ruff format --check` and strict mypy on the changed Python file.

## Risks

- The precision repair this spec was funded for does not exist. The dev measurement has no arm
  to run, and G-13 is reported from dev descriptively, as the owner's answer provides.
- A later author may retry the demotion. The test file and "What a safe rule would have needed"
  in spec.md are there for that case.
