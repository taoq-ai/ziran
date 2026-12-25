# Plan

| File | Change |
|---|---|
| `ziran/infrastructure/adapters/claude_agent_sdk_adapter.py` | new: the adapter |
| `ziran/application/factories.py` | the row `claude-agent-sdk` |
| `pyproject.toml`, `uv.lock` | the extra, not in `all` |
| `.github/workflows/` | the extra by name in the tests, the release tests and the examples |
| `tests/unit/test_claude_agent_sdk_adapter.py` | new: the scripted model and the tests |
| `tests/unit/test_adapter_contract.py` | the case for the kit |
| `examples/35-claude-agent-sdk-scan/` | an example with a subagent |
| `docs/`, `CHANGELOG.md` | the guide, the lists of frameworks, the entry |
| `function_adapter.py`, `specs/242-any-framework/spec.md` | three notes left from https://github.com/taoq-ai/ziran/pull/871 |

## Assumptions

- `options` is the name the agent file exposes. The SDK has no object called "agent", and its documentation calls this one `options`. A user survey or an issue that asks for another name overturns this. Adding a name later is compatible.
- Unset `setting_sources` means "nothing", against the SDK's own default. A scan that is not told to must not run the hooks of the person who scans. The warning says how to get the default back.
- The canned result as an error of the call is good enough. An agent may stop earlier than after a real result, so stub mode can miss a later step of an attack. A way to answer for a tool in a later SDK overturns this.
- Subagents that the program brings are not listed as agents, since the session message gives their names only and an invented tool list would be worse.
- ziran's own transcripts are deleted, because they hold attack prompts and live in the user's home among their own sessions.
- The extra takes `>=0.2.205,<0.3`. Stub mode depends on how hooks fail, and only this release was tested.
- The extra is not in `all`. The program is a large download (about 350 MB on disk) for everybody who installs `ziran[all]`, and taking it out after a release would break users. Putting it in later breaks nobody.
- A turn that ends at the agent's own `max_turns` counts as an answer: its tools ran, and that is evidence. An injected result that the model never read is no test, so such a turn stays unmeasured.
