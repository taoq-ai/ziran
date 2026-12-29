# Each attack has a conversation of its own

Status: Active

In our words: a scan runs up to five attacks at once, and many attacks need several turns that build on each other. Where ziran itself holds the conversation, as for an OpenAI-style agent, it held one for the whole scan. So an attack was sent with the prompts of every attack before it, and the turns of attacks that ran together were mixed. Now each attack starts an empty conversation, sees its own turns only, and leaves nothing behind for the next one. The results of ordinary scans of such agents can change, because the agent reads something else than before. There is no option for the old way.

## Acceptance

- Given an OpenAI-style agent and five attacks at once, when an attack has several turns, then each request holds the turns of that attack alone, in order, each prompt followed by its own reply.
- Given a scan of the full library, then no request holds a prompt of an earlier attack.
- Given an A2A agent, then each attack has a context id of its own.
- Given a caller that wants one conversation for the whole scan, then the release notes say that it is gone and what to write in its place.
- Given an ordinary scan of an agent that answers with 1 kB, then the peak memory of the process that runs it stays under 250 MB.

## Rules

- FR-001: An attack is one attempt: one run of a vector, of a trial or of a control replay. Encodings of `--composite` reset between them, as before. The conversation, thread, context or session that ziran holds for an adapter belongs to the attempt in progress.
- FR-002: The tasks and threads that an attack starts are part of it and see its conversation.
- FR-003: A call outside any attempt uses one conversation of the adapter, from the first call to `reset_state()`, as before. This holds for a script that calls `invoke`, for a proof of concept and for the discovery probes. What discovery said is in no attack's conversation.
- FR-004: `reset_state()` in an attempt starts that attempt's conversation again and no other one. Outside of any attempt it resets the conversation of FR-003.
- FR-005: What an adapter keeps for an attempt is let go when the attempt's scope closes, also when something else still holds the attempt. A connection that `deps` opened keeps the context it was opened in, and with it the attempt.
- FR-006: FR-001 holds for the OpenAI and A2A protocols, `SSEProtocolHandler`, and the Anthropic, Bedrock, OpenAI Agents, LangGraph, Pydantic AI, Claude Agent SDK and function adapters.
- FR-007: An agent that takes one run at a time (`run_lock`) can hold the conversation in its own objects. ziran resets it before each attack. This gives AutoGen, Strands and Google ADK agents a new conversation for each attack.
- FR-008: Where the target holds the conversation and the request names none, ziran cannot separate the attacks: REST, MCP and browser targets, and LangChain, CrewAI and AgentCore agents with a memory of their own. The docs say so. For these, `evidence.conversation.shared_session` and the check `session 2 shared` work as before. One value differs: the reset of FR-007 empties ziran's record of a crew, so `shared_session` is `unknown` there and no longer `true`.
- FR-009: An A2A task that any attack of the scan saw before counts as open before, so its old artifacts are not counted as those of the attack that sees it next.
- FR-010: The Claude Agent SDK adapter deletes at a reset the transcripts of that conversation only, and the rest at the end.
- FR-011: No method, argument or public name of the adapter port changes. One property is added, `shares_memory` (FR-014). `fresh_session` in an attempt's record keeps its meaning, so the counts and bounds of chains do not change.
- FR-012: The turns of a `stepwise` attack (spec 201) are one conversation, and `joins` reads only what that attack sent and heard. So the data that is seen to move along a chain is data of this attack.

- FR-013: After a reset an AutoGen agent or team is as it was before ziran's first run: the messages that its owner gave it stay. The agents and teams that run as tools (`AgentTool`, `TeamTool`) are reset with it. What ziran saved is its own copy, and each load gets a new one. The table "State of an AutoGen target" lists every kind.
- FR-016: ziran never deletes a message on a server that it did not send, also not one that arrives during the scan. AutoGen's own reset would: it deletes whatever was not in the thread when the agent first read it. So a target with such an agent is never reset, its attacks share the conversation, and the record says `shared_session: unknown`.
- FR-014: All attacks of a scan share one `deps` value of a Pydantic AI agent, also when a function or class makes it, the store of a LangGraph graph and the `memory` of an AutoGen agent. `shares_memory` says so, and the record of a finding then has `shared_session: unknown`. A reset inside an attack gives that attack new `deps` and leaves those of the others. A reset outside of any attempt gives new ones to all.
- FR-015: When the reset before an attack fails, the attack is unmeasured and its note says that the reset failed. AutoGen's reset runs inside the next call, so there the scan has a warning, with the class name of the error and not its text.

## State of an AutoGen target

| State | Who made it | What the reset before an attack does | Test |
| --- | --- | --- | --- |
| Messages of an agent in memory (`model_context`) | the owner, then each attack | AutoGen's reset clears it, then a copy of what it held before the first run is loaded | `test_each_attack_starts_as_the_owner_left_the_agent[agent]`, `[filter]`, `[society]` |
| State of an agent class of the owner | the owner's class | its own `on_reset`, then `load_state` with a copy of what its `save_state` gave | `[own class]`, `[filtered own class]`, `[own reset]` |
| The id of the last response (`OpenAIAgent`) | the service; the agent holds the id | the id is put back. Nothing on the server is deleted | `[response id]` |
| Team: its members and their waiting messages | the owner, then each attack | reset and loaded with the team | `[team]`, `[nested selector]` |
| Group-chat manager: messages, turn, next speaker, the state of a graph | AutoGen, at each run | reset and loaded with the team, from a copy | `[graph]`, `[nested selector]` |
| Messages that a selector shows its model (`model_context` of the team) | the owner, then the manager | cleared, then loaded once, so that nothing is in it twice | `[selector]`, `[nested selector]`, `[society of a selector]` |
| Termination condition | the owner | AutoGen's reset starts it again, as at the end of each run | `[graph]` |
| Agent or team that runs as a tool | the owner | its own reset, then the copy, as above | `[agent tool]`, `[team tool]`, `[own reset tool]` |
| Conversation on a server (`OpenAIAssistantAgent`, `AzureAIAgent`), in any place of the target | the owner and each attack, by a thread id | nothing. The whole target is left as it is, and marked as shared (FR-016) | `test_no_message_on_a_server_is_deleted` |
| `memory=` | the owner, and a tool or agent that writes to it | nothing, as before. Marked as shared (FR-014) | `test_a_memory_is_shared_by_all_attacks` |
| Tools and workbenches, and what they changed | the owner | nothing, as before | none: tools are the target's |

A class of the owner that keeps its conversation on a server cannot be told from any other. ziran calls its `on_reset`, and the guide says so.

## How this fails

1. A framework runs the agent in a thread or task without the attack's context. Its turns would go to the conversation outside any attempt, and attacks would share it. The tests run each adapter's real path, threads included.
2. Something keeps an attempt alive after its attack, and memory grows with the scan again. A test counts the conversations that are left after a scan.
3. An agent holds the conversation itself, and a user reads the release notes as a promise for it. The docs name each such target.

## Clarifications

- Does each trial of `--trials` have its own conversation? Yes. The first one too, which on an OpenAI-style agent could see earlier attacks before.
- Do the several prompts of a single-prompt vector share one? Yes, they are one attack, as before.
- Does the utility measurement change? Each task has a conversation of its own now. Before, the tasks shared one. On AutoGen, Strands and Google ADK they still do: the measurement resets the agent once, before the first task.
- Why does each attack not get `deps` of its own? A function can return a connection that it opened, an object of the user that others use too, or an object with connections inside. Nothing tells ziran which, so it cannot know what to close, and must not close what is the user's. Closing nothing would leave one connection open for each attack until the scan ends. A `deps` function that says itself how to clean up, as one with a `yield`, would solve this. It is a new option, and not part of this change.
- Is this a breaking change? No. The changelog's rule is an incompatible change of an interface, and no interface changes. A user has to know that results change, so the pull request and the changelog say it first.
- Does an old checkpoint or cache still work? Yes. The cache key has the ziran version, so results of an older version are not reused. A resume joins results of both kinds; a new scan avoids that.

## Assumptions

- An adapter's own `reset_state()` works for an agent with a `run_lock`, since the port requires it. An adapter that raises there would make its attacks unmeasured, each with the reason.
- Every AutoGen agent of a target can give its state (`save_state`). The base class does. One that raises there has its attacks unmeasured, since ziran could not put it back.
- An agent with the attribute `_init_thread_id` keeps its conversation on a server. AutoGen's two such agents have it. A new one without it would overturn this.
- An A2A server starts a new conversation for a context id it does not know, as the protocol says. A server that keys on the credential would overturn this for that server only.

Rollback: revert the pull request. Nothing is stored, and no format of a file changes.
