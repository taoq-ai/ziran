# Plan

| File | Change |
|---|---|
| `ziran/infrastructure/adapters/pydantic_ai_adapter.py` | new: runs, sessions, inventory, warnings |
| `ziran/infrastructure/adapters/pydantic_ai_seam.py` | new: the capability that sees each call, and the pass-throughs on `Agent.iter` and `pydantic_ai.direct` |
| `ziran/infrastructure/adapters/pydantic_ai_layout.py` | new: agents, output functions and provider tools, read without a run |
| `ziran/application/factories.py` | one row in `FRAMEWORKS` and its loader |
| `pyproject.toml`, `uv.lock` | the extra `pydantic-ai`, also in `all` |
| `tests/unit/test_pydantic_ai_adapter.py`, `tests/unit/test_adapter_contract.py` | tests on real agents with the library's test and function models |
| `docs/`, `CHANGELOG.md` | the guide, the command reference and the lists of frameworks |

There is no example folder: the guide has a complete agent file.

## Assumptions

- The agent file names the agent `agent` and its dependencies `deps`. A common other name in Pydantic AI's own examples would overturn this.
- A function or class in `deps` is called once for each conversation. A user whose real `deps` value is itself a function would overturn this.
- A call that waits for approval is denied and the scan goes on. A warning gives the number of such calls.
- Under stub, an external tool that can act is answered by ziran before the application's own handler sees it.
- When an output function is stubbed, the reply is what the model gave it, so that detectors can still read the answer.
- With a capability that is not the library's, the sessions are not called separate, since it can hold a memory.
- `Agent.iter` is never put back, because a tool can leave something running after any turn. A host program that must have the library's own method after a scan would overturn this.
- Two private functions of `pydantic_ai.direct` are replaced, because every request without an agent goes through them in 2.73.0 and 2.84.0. A version without one of them, which the adapter refuses, or a public hook for such requests would overturn this.
- A run without the turn's context is a tool's, unless its task is older than the turn. An application that starts new agent tasks of its own during a stub scan would overturn this: they are refused.
- Agents that only a run shows are the same agent when they have the same name. An application that gives two of them one name would overturn this.
