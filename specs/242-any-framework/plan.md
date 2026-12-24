# Plan

| File | Change |
|---|---|
| `ziran/application/factories.py` | the table, and the loader reads it |
| `ziran/application/extensions.py` | `named_object`, shared by `--extension` and `--framework` |
| `ziran/application/calibration/family.py` | in-process names and hashed adapter files come from the table |
| `ziran/interfaces/cli/main.py` | `--framework` of `scan` and `discover` |
| `ziran/infrastructure/adapters/function_adapter.py` | new: the function adapter |
| `ziran/domain/interfaces/adapter.py`, `agent_scanner/result_builder.py` | one safe reader of `scan_warnings` |
| `ziran/testing.py` | new: the kit |
| `examples/32-any-framework/` | an example without a key |

## Assumptions

- The function keeps no memory of its own, so the adapter says that a reset isolates sessions. The guide asks for it and names `--memory-persists` for the other case. A user whose agent keeps one and does not say so overturns this.
- A named adapter runs its agent in this process. One that calls a remote service would get this process's package versions in its AI-BOM.
- One function belongs to one `FunctionAdapter` for the life of the process. A second one is refused, since the first would silently see nothing.
- An inventory of declared tools is `complete`, with the warning beside it. `partial` would add an "incomplete inventory" chain to every scan.
- `function` as the name of the row. It is provisional like the rest.
