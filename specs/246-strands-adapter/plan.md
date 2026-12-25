# Plan

| File | Change |
|---|---|
| `ziran/infrastructure/adapters/strands_adapter.py` | new: runs, sessions, the middleware, warnings |
| `ziran/infrastructure/adapters/strands_layout.py` | new: agents, tools and edges, read without a run |
| `ziran/application/factories.py` | one row in `FRAMEWORKS` |
| `pyproject.toml`, `uv.lock` | the extra `strands`, also in `all` |
| `tests/unit/test_strands_adapter.py`, `tests/unit/test_adapter_contract.py` | tests on real agents with a scripted model |
| `examples/34-strands-agent/` | a graph that needs no key |
| `docs/`, `CHANGELOG.md` | the guide, the command reference and the lists of frameworks |

## Assumptions

- The agent file names the object `graph`, `swarm` or `agent`, in this order. A common other name in Strands' own examples would overturn this.
- A turn that pauses for a person counts as an empty answer and not as an error, so the scan goes on. The warning gives the number of such turns.
- A turn that fails or is cancelled leaves no trace in the conversation. Keeping half a turn would let the next attack read it.
- Replacing Strands' default printing handler is right for a scan. A user who wants the text in the terminal sets a handler.
- 34 as the number of the example, since 33 is likely to go to the adapter built at the same time.
- `run_lock` is the name that the open pull request 870 gives to the scanner's lock. If it lands under another name, the adapter still runs one turn at a time, but the wait counts against the attack's timeout.
