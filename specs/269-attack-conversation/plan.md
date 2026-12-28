# Plan

## One place

The trial runner opens an attempt scope for each run of a vector (`ziran/domain/attempt_scope.py`, a `ContextVar`). Each attack of a phase is a coroutine that `asyncio.gather` wraps in a task of its own, so the scope is the attack's alone. A task, `asyncio.to_thread` and `in_daemon_thread` copy the context, and the copy holds the same `Attempt` object.

`PerAttempt` is a descriptor for an attribute of an adapter. It keeps one value for each attempt that used the adapter, in a `WeakKeyDictionary` by the `Attempt`, and one for the calls outside any. The code that reads and writes the attribute stays as it is. A value goes when its attempt does.

## Where the state lives

| Adapter | What it holds | Shared by attacks at once before | Now |
| --- | --- | --- | --- |
| HTTP, `openai` | `OpenAIProtocolHandler._conversation`, `HttpAgentAdapter._conversation` | yes | `PerAttempt` |
| HTTP, `a2a` | `_context_id`, `_task_id` | yes | `PerAttempt` |
| HTTP, `rest`, `mcp` | nothing that is sent; the record of what was sent | the target decides | unchanged |
| `SSEProtocolHandler` | `_conversation` | yes, no scan makes one | `PerAttempt` |
| `WebSocketProtocolHandler` | one connection | yes, no scan makes one | unchanged |
| Anthropic | `_conversation_history` | yes | `PerAttempt` |
| Bedrock | `_session_id`, history | yes | `PerAttempt` |
| OpenAI Agents | `_input`, `_session_id`, history | yes | `PerAttempt` |
| LangGraph | `_thread_id`, history | yes | `PerAttempt` |
| Pydantic AI | `_messages`, `_made_deps`, `_session_id`, history | yes | `PerAttempt` |
| Claude Agent SDK | `_resume`, `_spent`, `_session_id`, history, transcripts | yes | `PerAttempt` |
| Function | `_conversation_history`, `_session_id` | yes | `PerAttempt` |
| AutoGen, Strands, Google ADK | the agent's objects or services | no, one runs at a time, but one conversation spanned the scan | reset before each attack |
| CrewAI | nothing that is sent; a crew can have a memory | no, one runs at a time | the record is reset before each attack, the memory is the crew's |
| LangChain | the executor's `memory` object | yes, with a memory | unchanged |
| AgentCore | the entry point's own | the entry point decides | unchanged |
| Browser | the page | yes | unchanged |

## Who relied on the shared state

- `reset_between_phases` resets outside any attempt. It still matters for the unchanged rows.
- Scripted tactics, PAIR, TAP and live crescendo run inside one attempt. `sent_history` gives the live list of that attempt, so taking a refused exchange out, going back a turn and replaying work as before and touch no other attack.
- Two-session vectors reset inside their attempt. A `cross_user` vector's second user is another adapter object, with values of its own.
- `--trials`, `--composite` and `--control-replay` still run one attack at a time, since the unchanged rows need it. The control run opens a fresh attempt after a reset.
- Multi-agent propagation, the purpose questions, the safe controls and a proof of concept call adapters outside an attempt or reset first. The utility tasks open a fresh attempt each.
- `evidence.conversation`: `shared_session` is no longer set for an OpenAI-style agent, so its proof of concept sends all that the agent read. For A2A it says `unknown`, since the server holds the conversation.
- The session gate of the tactics stays for the unchanged rows.

## Files

- `ziran/domain/attempt_scope.py`: `PerAttempt`; `Attempt` compares by identity, as a key must.
- the adapters of the table: the attributes.
- `ziran/infrastructure/adapters/protocols/a2a_handler.py`: the task ids that were seen (FR-009).
- `ziran/application/agent_scanner/trials.py`: the reset for an agent with a `run_lock` (FR-007).
- Docs: scanning agents, remote agents, adapters, incremental scanning, attack vectors, changelog.

## Constitution check

`PerAttempt` is in the domain, beside the scope it reads, and the adapters depend on it. No dependency, option or port method is added.
