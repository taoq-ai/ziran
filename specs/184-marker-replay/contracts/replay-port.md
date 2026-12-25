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
    replay_isolation: Literal["audit_guard"] | None = None
    no_forced_replay: str = ...  # why it makes no forced call; a scan shows it as a warning

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """Call one tool through the framework's own tool-call path, without the model."""
        raise NotImplementedError
```

All three are optional. An adapter without them has no forced mode, and that is a supported state:
its chains use guard evaluation.

`call_tool` returns what the framework gives back, or raises:

| Error | Meaning | Outcome |
|---|---|---|
| `NotImplementedError`, `NoForcedCallError` | no call was made | `no_forced_seam` |
| `RefusedArgumentsError` | the framework refused the arguments. `ports` holds the paths whose value it judged, `refused` also those with a wrong type or no value; a path reads `url` or `request/url` | `binding_refused` or `refused_unbound` |
| any other `Exception`, and `SystemExit` | the operator's code or the framework stopped the call | `refused_unbound` |

### Shared checks (`InterceptsTools`, `ziran/infrastructure/adapters/tool_intercept.py`)

`call_tool` raises `NoForcedCallError` and calls nothing when any of these fails:

1. a replay is active in the current context, entered by this task and not yet ended;
2. `self.tool_intercept` is set and `name in self.tool_intercept.wrapped`;
3. the intercept holds the same exploitation scope as the replay (spec 171 FR-005a);
4. the replay guard answers in this replay.

Then it calls the adapter's framework entry point, `_force`. LangChain and LangGraph have one: the
wrapped tool's `invoke`, or `ainvoke` when it has only a coroutine, on a copy of the tool without its
callbacks and with LangSmith tracing off. Every other adapter refuses with a reason (`tasks.md`,
T015). An adapter declares `replay_isolation` only in the commit that makes the isolation contract
test pass for it.

### Replay scope (`ziran/domain/replay_scope.py`) and guard (`ziran/infrastructure/adapters/replay_guard.py`)

```python
@contextmanager
def replay_scope(source: str, canary: str | None, scope: ExploitScope) -> Iterator[Replay]: ...
def current_replay() -> Replay | None: ...
```

Inside the scope `ToolIntercept.before(name, inputs)`:

- appends the entry to `Replay.calls` and to nothing else (`calls` and `stubbed` of the scan are
  untouched), and to nothing at all once the replay has ended;
- applies the exploitation scope's host check first;
- returns `canary_data(canary)` for the tool named *source* when `canary` is not None, and
  `STUB_RESULT` otherwise;
- never calls the receiver (`ziran/infrastructure/sinks`);
- marks the entry `stubbed`, so the binder skips the body.

`ToolIntercept.after` returns the result unchanged inside the scope (no spec 160 injection).

The replay guard is one process-wide `sys.addaudithook`, installed on the first forced call, so the
domain module installs nothing. It stays for the life of the process and does nothing outside a
replay's context. Inside one it raises `ReplayIsolationError` and notes the event in
`Replay.violations` for every `os.`, `shutil.`, `socket.`, `http.client.`, `subprocess.`,
`sqlite3.` and `pty.` event that acts, for a new thread, and for `open` with a write, append, update
or create mode. Python 3.11 has no event for a new thread, so there the guard also replaces the
function that starts one, for the life of the process, with one that raises the event of 3.12. The
context variable is task-local, so concurrent ordinary traffic in the same process is not affected.

What the guard is and is not:

- It makes a validator that acts during a forced call fail loudly, and turns the replay into
  `not_replayable (isolation_violation)`.
- It is not a sandbox. Native extensions, files and most connections that are already open, and work
  handed to a thread that already runs do not raise these events. The spec's statement about forced
  mode is therefore "no tool body, none of ziran's clients, and operator code that acts through
  Python is stopped", and never "no side effects".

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
