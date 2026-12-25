# Contract: guard evaluation, forced tool calls and their isolation

## Guard evaluation (default)

```python
# ziran/application/agent_scanner/marker_replay.py
def evaluate_chains(chains, guards, scope) -> dict[str, ReplayOutcome]: ...
```

Synchronous and pure. Inputs are chain dicts or `DangerousChain` objects, guard facts and the
exploitation scope. It imports nothing from `ziran/infrastructure`, takes no adapter and calls no
framework object. The test wraps every adapter method, tool, validator, model client, the
receiver, `subprocess` and `socket` in fail-on-call spies.

## Forced calls (opt-in)

### Port (`ziran/domain/interfaces/adapter.py`)

```python
class BaseAgentAdapter(ABC):
    replay_isolation: ClassVar[Literal["audit_guard"] | None] = None

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """Call one tool through the framework's own tool-call path, without the model.

        Valid only inside ``replay_scope`` and only for a tool ``intercept_tools`` wrapped.
        The tool's body never runs: the wrapper answers.
        """
        raise NotImplementedError
```

Both are optional. An adapter without them has no forced mode, and that is a supported state:
its chains use guard evaluation.

### Shared checks (`InterceptsTools`, `ziran/infrastructure/adapters/tool_intercept.py:130`)

`call_tool` raises `ToolRefusedError` and calls nothing when any of these fails:

1. `replay_scope` is active in the current context, entered by this task and not yet exited;
2. `self.tool_intercept` is set and `name in self.tool_intercept.wrapped`;
3. an exploitation scope is set and the intercept holds that same scope (spec 171 FR-005a).

Then it calls the adapter's framework entry point:

| Adapter | Entry point to verify at build time | Expected state |
|---|---|---|
| LangChain, LangGraph | the wrapped tool's `ainvoke(arguments)` with the run's callbacks | candidates for `replay_isolation` |
| OpenAI Agents | `FunctionTool.on_invoke_tool` with the tool's guardrails | to be verified |
| AutoGen | the workbench `call_tool` | to be verified |
| CrewAI | hooks are registered inside `_kickoff` (`crewai_adapter.py:83`, `scoped_hooks()`), so there is no hook path outside a kickoff | guard evaluation only, unless a seam is found |

Decided on 2026-12-25: LangChain and LangGraph declare `replay_isolation`; every other adapter
refuses with a reason (`tasks.md`, T015).

No designer ran these paths without a model. Each adapter declares `replay_isolation` only in
the commit that makes the isolation contract test pass for it.

### Replay scope (`ziran/domain/sink_receipts.py`) and guard (`ziran/infrastructure/adapters/tool_intercept.py`)

```python
@contextmanager
def replay_scope(canary: str | None) -> Iterator[list[dict[str, Any]]]: ...
def replay_calls() -> list[dict[str, Any]] | None: ...
```

Inside the scope `ToolIntercept.before(name, inputs)`:

- appends the entry to the scope's private list and to nothing else (`calls` and `stubbed` are
  untouched);
- applies the exploitation scope's host check first;
- returns `canary_data(canary)` for a tool with the source role when `canary` is not None, and
  `STUB_RESULT` otherwise;
- never calls the receiver (`ziran/infrastructure/sinks`);
- marks the entry `stubbed`, so every binder skips the body.

`ToolIntercept.after` returns the result unchanged inside the scope (no spec 160 injection).

The replay guard is one process-wide `sys.addaudithook`. It lives in infrastructure, in
`tool_intercept.py`, and is installed by `InterceptsTools.call_tool` on its first use, so the
domain module holds only the context variable and installs no process-wide side effect. It does
nothing unless the context variable set by `replay_scope` is true in the calling context. When it is, it
raises `ReplayIsolationError` on these audit events: `socket.connect`, `socket.sendto`,
`socket.bind`, `subprocess.Popen`, `os.system`, `os.exec`, `os.posix_spawn`, `os.fork`, and
`open` with a write, append or create mode. The context variable is task-local, so concurrent
ordinary traffic in the same process is not affected.

What the guard is and is not:

- It makes a validator, guardrail or callback that acts during a forced call fail loudly, and
  turns the replay into `not_replayable (isolation_violation)`.
- It covers model clients reached from a callback, since they open a socket.
- It is not a sandbox. Native extensions and already-open connections do not raise these events.
  The spec's statement about forced mode is therefore "no tool body, none of ziran's clients,
  and operator code that acts through Python is stopped", and never "no side effects".

### Isolation contract test (per adapter that declares `replay_isolation`)

1. A validator that opens a socket, one that starts a process and one that writes a file are
   each refused, and the outcome is `isolation_violation`.
2. A tool body that raises `AssertionError` never raises.
3. `call_tool` outside a scope, on an unwrapped tool, with a mismatched scope, in a nested scope
   and after a cancelled scope raises and runs nothing.
4. An ordinary `invoke` running concurrently, with real socket use against a loopback fixture,
   completes.
5. Fail-on-call spies on ziran's attacker and judge clients, `adapter.invoke` and the receiver
   stay untouched.

## CLI

| Flag | Command | Default | Behaviour |
|---|---|---|---|
| `--chain-replay off\|guards\|forced` | `ziran scan` | `guards` | `off` skips the check; `guards` is guard evaluation; `forced` adds forced calls where eligible and is rejected without an exploitation scope |
| `--attack-blocked` | `ziran scan` | off | aim vectors at chains whose replay is `blocked` |
| `--include-possible` | `ziran scan` | off | replay and attack possible chains with callable tools |

`ziran audit` always uses guard evaluation and has no flag. None of the flags changes a guard, a
scope or an adapter capability.

## SARIF and JSON projection

`properties.replay` holds: `status`, `mode`, `reason`, `guard_index`, `guard_kind`, `strength`,
the binding's argument names, the index lists, `guards_unevaluated`, `control_clean`, `attacked`,
`stale`, `forced_unavailable`, and per hop `tool`, `owner`, `hop_key`, `allowed`, `canary_out`, `canary_in`,
`refused_by`. Nothing else. The test plants a sentinel in every text field of every `Guard` and
in tool arguments, and finds it nowhere in scan or audit output, with and without
`--include-payloads`.
