# Plan

| File | Change |
|---|---|
| `ziran/infrastructure/adapters/google_adk_adapter.py` | new: runs, sessions, what a call may do, warnings |
| `ziran/infrastructure/adapters/google_adk_plugin.py` | new: the plugin, the guard on a tool, and runs that a tool starts |
| `ziran/infrastructure/adapters/google_adk_layout.py` | new: agents, tools and edges, read without a run |
| `ziran/application/factories.py` | one row in `FRAMEWORKS` |
| `pyproject.toml`, `uv.lock` | the extra `google-adk`, also in `all` |
| `tests/unit/test_google_adk_adapter.py`, `tests/unit/test_adapter_contract.py` | tests on real agents with a scripted model |
| `examples/37-google-adk-agent/` | an agent and a sub-agent that need no key |
| `docs/`, `CHANGELOG.md` | the guide, the command reference and the lists of frameworks |

## Assumptions

- The agent file names the object `app`, `root_agent` or `agent`, in this order. `root_agent` and `app` are the names that ADK's own command line looks for.
- A `Runner` is not taken. It carries the user's session service, and ziran must not write to that. The guide says to pass the `App` or the root agent.
- Every text that the agents show counts as the answer, since ADK shows each of them to the user.
- An agent class with a run method of its own stops `--tools stub`. Its code can act without a tool call. If custom agents turn out to be the usual way to order sub-agents, a warning in place of the stop would be the change to discuss.
- A turn that waits for a person counts as an empty answer and not as an error, so the scan goes on. The warning gives the number of such turns.
- Synchronous tools run in ADK's own thread pool and not on the event loop, so that a slow one does not stop the timeout of the attack. A tool that needs the thread it was made in would overturn this.
- `run_lock` is the name that https://github.com/taoq-ai/ziran/pull/870 gives to the scanner's lock. If it lands under another name, the adapter still runs one turn at a time, but the wait counts against the attack's timeout.
