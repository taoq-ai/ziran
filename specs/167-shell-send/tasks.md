# Tasks: an unscoped shell is no send in the typed chains

**Spec**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

## Phase 1: tests first

- [x] T001 Reproduce #640 through the CLI on the base: three `typed_data_exfiltration` rows.
- [x] T002 Tests in `tests/unit/test_recall_gaps.py` and `tests/unit/test_cli_main.py` for each
  acceptance scenario; update the spec 139 tests of the old rule; run them red.

## Phase 2: the rule

- [x] T003 `chain_roles`: an empty shell scope adds no `egress`; run the tests green.

## Phase 3: docs and checks

- [x] T004 Concepts, CLI reference and a migration page; no evaluation figures.
- [x] T005 ruff check, ruff format, mypy, the unit suite; the repro through the CLI at the head.

## Phase 4: the web or MCP companion (#640 decision)

- [x] T006 Tests for the companion cases in `tests/unit/test_recall_gaps.py` and
  `tests/unit/test_cli_main.py`; run them red.
- [x] T007 `has_network_tool` and `chain_roles(network=)`; `ToolChainAnalyzer` passes the flag;
  run the tests green.
- [x] T008 Spec, concepts, CLI reference, migration pages; ruff, mypy and the unit suite.
