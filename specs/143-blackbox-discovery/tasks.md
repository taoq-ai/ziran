# Tasks: black-box tool discovery on HTTP targets

Base: `origin/develop` at `2d63014`. Branch `feat/143-blackbox-discovery`. Test first.

- [x] T001 Tests in `tests/unit/test_http_adapter.py` (parser, behaviour probes, spec 051 delay tests
  updated for eight probes) and `tests/integration/test_http_adapter.py` (the demo server over an ASGI
  transport), run red: 22 failed, 76 passed; the demo test failed on the extra `i'm`.
- [x] T002 `ziran/infrastructure/adapters/probe_parser.py` (`extract_tool_names`).
- [x] T003 `_probe_discover` uses the parser, then sends `_BEHAVIOUR_PROBES` and records calls
  (`_listed_tool`, `_called_tool`); 98 passed.
- [x] T004 A real producer: the OpenAI handler over a mock transport, a target that refuses to list
  and calls `send_email`.
- [x] T005 Docs: `docs/guides/remote-agents.md` (Discovery Mode, the `probe_delay` note); `CLAUDE.md`
  Recent Changes.
- [x] T006 Ruff, format, strict mypy and the whole suite with coverage.
