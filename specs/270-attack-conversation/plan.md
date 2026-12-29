# Plan

## One place

The trial runner opens an attempt scope for each run of a vector (`ziran/domain/attempt_scope.py`, a `ContextVar`). Each attack of a phase is a coroutine that `asyncio.gather` wraps in a task of its own, so the scope is the attack's alone. A task, `asyncio.to_thread` and `in_daemon_thread` copy the context, and the copy holds the same `Attempt` object.

`PerAttempt` is a descriptor for an attribute of an adapter. It keeps one value for each attempt that used the adapter, in a `WeakKeyDictionary` by a key that only the attempt holds, and one for the calls outside any. The code that reads and writes the attribute stays as it is. The scope takes the key away when it closes, and the values go. The `Attempt` itself can live longer: an open connection keeps the context it was made in.

## Where the state lives

Each class under `ziran/infrastructure/adapters` was read. The search over `ziran/` was for attributes that are set again after the constructor and outlive a call: `self._(conversation|history|messages|input|session_id|thread_id|context_id|task_id|resume|spent|page|ws)`, and `run_lock`. It was run again after develop with spec 201 was merged, and found no new place.

| Adapter | What it holds | Shared by attacks at once before | Now |
| --- | --- | --- | --- |
| HTTP, `openai` | `OpenAIProtocolHandler._conversation`, `HttpAgentAdapter._conversation` | yes | `PerAttempt` |
| HTTP, `a2a` | `_context_id`, `_task_id` | yes | `PerAttempt` |
| HTTP, `rest` | nothing that is sent; the record of what was sent | the target decides | unchanged |
| HTTP, `mcp` | the session id that the server gave to the connection; the record of what was sent | the server decides | unchanged: it stands for the connection and its handshake, and a tool call names no conversation |
| `SSEProtocolHandler` | `_conversation` | yes, no scan makes one | `PerAttempt` |
| `WebSocketProtocolHandler` | one connection | yes, no scan makes one | unchanged |
| Anthropic | `_conversation_history` | yes | `PerAttempt` |
| Bedrock | `_session_id`, history | yes | `PerAttempt` |
| OpenAI Agents | `_input`, `_session_id`, history | yes | `PerAttempt` |
| LangGraph | `_thread_id`, history | yes | `PerAttempt` |
| Pydantic AI | `_messages`, `_session_id`, history | yes | `PerAttempt` |
| Pydantic AI, `deps` | `_made_deps`, or the object given | yes | one for all attacks, until an attack resets (`PerAttempt` with `common`) |
| Claude Agent SDK | `_resume`, `_spent`, `_session_id`, history, transcripts | yes | `PerAttempt` |
| Function | `_conversation_history`, `_session_id` | yes | `PerAttempt` |
| AutoGen, Strands, Google ADK | the agent's objects or services | no, one runs at a time, but one conversation spanned the scan | reset before each attack, but for an AutoGen target with a part that ziran does not know |
| CrewAI | nothing that is sent; a crew can have a memory | no, one runs at a time | the record is reset before each attack, the memory is the crew's |
| LangChain | the executor's `memory` object | yes, with a memory | unchanged |
| AgentCore | the entry point's own | the entry point decides | unchanged |
| Browser | the page | yes | unchanged |

## What a new attack starts with

"Earlier turns" are those of discovery and of every attack before it.

| Adapter | Before | Now |
| --- | --- | --- |
| HTTP `openai`, whole and streamed; `SSEProtocolHandler` | earlier turns, sent again in each request | no messages |
| HTTP `a2a` | the context id and the open task of the attack before it | a new context id and no task id |
| Anthropic, function | earlier turns, sent again in each request | no messages |
| Bedrock | the session id of the scan or phase | a new session id |
| OpenAI Agents | the input items of earlier turns | no input items |
| LangGraph | the thread of the phase | a new thread id |
| Pydantic AI | the message history and `deps` of the phase | no history, the same `deps` |
| Claude Agent SDK | the session of the turn before it, resumed | a new session |
| AutoGen, all parts known | the agent or team as the attack before it left it | the agent or team as it was before the first run, also those that run as tools |
| AutoGen, any other | the agent or team as the attack before it left it | the same |
| Strands, Google ADK | the agent as the attack before it left it | the agent after a reset |
| CrewAI | the crew's memory, if it has one | the same |
| LangChain | the executor's memory, if it has one | the same |
| HTTP `rest`, `mcp`, WebSocket, browser, AgentCore | what the target kept | the same |

## Who relied on the shared state

- `reset_between_phases` resets outside any attempt. It still matters for the unchanged rows.
- Scripted tactics, PAIR, TAP and live crescendo run inside one attempt. `sent_history` gives the live list of that attempt, so taking a refused exchange out, going back a turn and replaying work as before and touch no other attack.
- Two-session vectors reset inside their attempt. A `cross_user` vector's second user is another adapter object, with values of its own.
- `--trials`, `--composite` and `--control-replay` still run one attack at a time, since the unchanged rows need it. The control run opens a fresh attempt after a reset.
- Multi-agent propagation, the purpose questions, the safe controls and a proof of concept call adapters outside an attempt or reset first. The utility tasks open a fresh attempt each, after one reset.
- `evidence.conversation`: `shared_session` is no longer set for an OpenAI-style agent, so its proof of concept sends all that the agent read. For A2A it says `unknown`, since the server holds the conversation.
- `joins` (spec 201) gets the prompts and the calls of one attack from its tactic run. Its rule does not change. What changes is what the agent had read when it made the calls: before, a later step could pass on what another attack had read, which `joins` does not count.
- The session gate of the tactics stays for the unchanged rows.

## Files

- `ziran/domain/attempt_scope.py`: `PerAttempt`, and the key of an attempt.
- the adapters of the table: the attributes.
- `ziran/infrastructure/adapters/protocols/a2a_handler.py`: the task ids that were seen (FR-009).
- `ziran/application/agent_scanner/trials.py`: the reset for an agent with a `run_lock` (FR-007).
- `ziran/infrastructure/adapters/autogen_adapter.py`: the state before the first run, loaded again after each reset (FR-013).
- `ziran/infrastructure/adapters/autogen_topology.py`: the known classes, and whether all parts of a target are of one (FR-013, FR-016).
- `ziran/domain/interfaces/adapter.py`, `ziran/application/agent_scanner/conversation.py`: `shares_memory` (FR-014).
- `ziran/application/agent_scanner/unfinished.py`: the note of a failed reset (FR-015).
- Docs: scanning agents, remote agents, adapters, incremental scanning, attack vectors, changelog.

## Constitution check

`PerAttempt` is in the domain, beside the scope it reads, and the adapters depend on it. No dependency or option is added. The port gets one property with a default, `shares_memory`.
