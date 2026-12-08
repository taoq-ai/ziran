# Plan: black-box tool discovery on HTTP targets

1. Tests first: the parser (acceptance 3, bounds, stop words), the refusing target that calls
   `send_email` (acceptance 2), the demo server over an ASGI transport (acceptance 1), and the
   spec 051 delay tests updated for the added probes. Run red.
2. `ziran/infrastructure/adapters/probe_parser.py`: `extract_tool_names(reply)`, stdlib `re` only.
3. `ziran/infrastructure/adapters/http_adapter.py`: `_probe_discover` uses the parser, then sends
   `_BEHAVIOUR_PROBES` and records each call through `_recorded_tool`.
4. Docs: `docs/guides/remote-agents.md`, the discovery section and the `probe_delay` note.

No new dependency. Not edited: the protocol handlers, `discovered_tools`, the scanner.

Rollback: revert the merge commit; code and docs only, no migration.
