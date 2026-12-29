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
- FR-007: An agent that takes one run at a time (`run_lock`) can hold the conversation in its own objects. ziran resets it before each attack. This gives Strands and Google ADK agents, and AutoGen targets of FR-013, a new conversation for each attack.
- FR-008: Where the target holds the conversation and the request names none, ziran cannot separate the attacks: REST, MCP and browser targets, and LangChain, CrewAI and AgentCore agents with a memory of their own. The docs say so. For these, `evidence.conversation.shared_session` and the check `session 2 shared` work as before. One value differs: the reset of FR-007 empties ziran's record of a crew, so `shared_session` is `unknown` there and no longer `true`.
- FR-009: An A2A task that any attack of the scan saw before counts as open before, so its old artifacts are not counted as those of the attack that sees it next.
- FR-010: The Claude Agent SDK adapter deletes at a reset the transcripts of that conversation only, and the rest at the end.
- FR-011: No method, argument or public name of the adapter port changes. One property is added, `shares_memory` (FR-014). `fresh_session` in an attempt's record keeps its meaning, so the counts and bounds of chains do not change.
- FR-012: The turns of a `stepwise` attack (spec 201) are one conversation, and `joins` reads only what that attack sent and heard. So the data that is seen to move along a chain is data of this attack.

- FR-013: ziran puts an AutoGen target back before each attack only if every agent, team and message context in it is of a kind that is known to keep all of its state in memory. The target is then as it was before ziran's first run: the messages that its owner gave it stay, and the agents and teams that run as tools (`AgentTool`, `TeamTool`) are put back with it. Each load gets its own copy of what was saved. The known kinds are named in one place, `IN_MEMORY` and `IN_MEMORY_EXTENSIONS` in `autogen_topology.py`.
- FR-016: ziran never deletes a message on a server that it did not send, also not one that arrives during the scan. So a target with anything in it that FR-013 does not know is never reset, never saved and never loaded. Its attacks share the conversation, the record says `shared_session: unknown`, and the scan has a warning that names the class. What ziran did not know at the first run stays on record as shared, also when it is known later, since its state was not saved.
- FR-014: All attacks of a scan share one `deps` value of a Pydantic AI agent, also when a function or class makes it, the store of a LangGraph graph and the `memory` of an AutoGen agent. `shares_memory` says so, and the record of a finding then has `shared_session: unknown`. A reset inside an attack gives that attack new `deps` and leaves those of the others. A reset outside of any attempt gives new ones to all.
- FR-015: When the reset before an attack fails, the attack is unmeasured and its note says that the reset failed. AutoGen's reset runs inside the next call, so there the scan has a warning, with the class name of the error and not its text.

## State of an AutoGen target

ziran looks at every agent and team of the target: the members of teams, nested teams, the agent behind a filter and each filter, the team in a `SocietyOfMindAgent`, what runs as a tool, and the `model_context` of each. One that is not known decides for the whole target. The tests are in `tests/unit/test_autogen_adapter.py`. Each row has a test for at least one of its classes; the rest were run once at 0.7.0 and 0.7.5, five attacks each.

| What is in the target | Known | Before each attack | Test |
| --- | --- | --- | --- |
| `AssistantAgent`, `CodeExecutorAgent`, `UserProxyAgent`, `MessageFilterAgent`, `SocietyOfMindAgent` | yes | AutoGen's reset, then the messages from before the first run are loaded | `test_each_attack_starts_as_the_owner_left_the_agent[agent]`, `[filter]`, `[society]` |
| `RoundRobinGroupChat`, `SelectorGroupChat`, `Swarm`, `GraphFlow`, `MagenticOneGroupChat` | yes | the team is reset, then it is loaded with its members, waiting messages, turn, next speaker and graph | `[team]`, `[graph]`, `[selector]`, `[nested selector]`, `[society of a selector]` |
| `UnboundedChatCompletionContext`, `BufferedChatCompletionContext`, `HeadAndTailChatCompletionContext`, `TokenLimitedChatCompletionContext` | yes | loaded last and once, so that nothing is in it twice | `[agent]`, `[selector]`, `[nested selector]` |
| `OpenAIAgent` of `autogen_ext` | yes: an id and a list | the id of the last response is put back. Nothing on the server is deleted | `[response id]`, `[response id in a filter]` |
| `MagenticOneCoderAgent`, `VideoSurfer` of `autogen_ext` | yes: each is an `AssistantAgent` with a prompt and tools | as `AssistantAgent` | `test_every_autogen_class_is_known_or_left_alone` |
| An agent or team of these that runs as a tool | yes | its own reset, then loaded | `[agent tool]`, `[team tool]`, `[selector as a tool]` |
| `OpenAIAssistantAgent`, `AzureAIAgent` | no: the conversation is on a server | nothing | `test_no_message_on_a_server_is_deleted[alone]`, `[team]`, `[tool]` |
| `FileSurfer`, `MultimodalWebSurfer`, and so `MagenticOne`, which has both | no: what they save leaves out their messages and the open file or page | nothing | `test_every_autogen_class_is_known_or_left_alone` |
| A subclass of a known class with an `__init__` and names of its own, or a subclass of that, or with a mixin | yes: AutoGen's own code is what runs | as the known class | `[own subclass]`, `[own subclass of it]`, `[own subclass with own parts]`, `[own team]`, `[own filter]`, `[own context]`, `test_a_subclass_that_only_adds_is_known` |
| A subclass of a known class that has a name which AutoGen's class has or sets on its objects, or `__getattr__`, `__slots__` or a metaclass | no: other code can run | nothing | `test_a_subclass_that_changes_what_autogen_runs_is_left_alone` |
| Any other agent, team or message context class of the owner or of another package, also one with the name of a known class | no: only its author knows what its methods do | nothing | `test_no_message_on_a_server_is_deleted`, `test_a_class_of_the_owner_is_left_alone` |
| An object of a known class with a method replaced on it | no, for the same reason | nothing | `test_a_class_of_the_owner_is_left_alone[replaced method]` |
| A class that a later AutoGen adds | no, until someone lists it | nothing | `test_every_autogen_class_is_known_or_left_alone` |

Three things have state and do not decide:

- A termination condition, also one of the owner. AutoGen itself resets it at the end of each run, so the reset before an attack calls nothing that a run does not.
- `memory=`. No reset touches it. All attacks share it, and the record says so (FR-014).
- Tools, workbenches and model clients, and what they changed. No reset touches them. A plain function tool that calls an agent is one of these: ziran does not see that agent, never resets it, and cannot say that its conversation is shared.

A subclass is known when nothing in it can come between AutoGen's code and what that code works on. ziran looks at every class that the object has and the known class does not, a second base included. None of them may have a name that the known class or a base of it has, `__init__` apart, or an attribute that AutoGen's code sets, read from that code. So a property over `_model_context`, `_messages` or `_wrapped_agent` is not known, and a private helper of the owner is no obstacle. A value set on the object may not hide a method of the known class.

An `__init__` can only put another object into what AutoGen holds:

- A message context, the agent behind a filter, a member of a team, the inner team of a society and what runs as a tool are parts of the target, and each is looked at for itself.
- A workbench, a memory, a model client and the messages in a context are not reached by a reset, save or load of a known class. AutoGen's `clear()` puts a new list in place of the old one. `[own subclass with own parts]` has a workbench, memory and client that fail when they are reached.
- A termination condition and a runtime can be given to any team. The first is in the list above. A runtime carries the calls to AutoGen's own objects.

What the owner of a class that is not known loses: attacks share a conversation, so one can change the result of a later one, and the warning says so. Trials do not count as fresh sessions. Attacks with a second session do not run. The safe controls do not count as fresh. On develop ziran resets such a class between trials, in two-session attacks and, when a caller asks for it, between phases, and that can delete a message that arrives during the scan. What the owner can do: build the target from known classes, give the methods of a subclass names that AutoGen does not use, or scan a copy with a conversation of its own.

AutoGen resets on its own too, inside a run: a `SocietyOfMindAgent` resets its inner team after each turn, and a `MagenticOneGroupChat` its members when it makes a new plan. With an agent inside whose conversation is on a server, that can delete a message which arrived during the scan. This is part of what the target does for any caller, and ziran does not change it.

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
- The known classes keep their state in memory and give all of it, in every version of AutoGen that the extra allows. 0.7.0 and 0.7.5 were read and run. A version that changes this for a known class would overturn it; the test finds new classes, not new behaviour of old ones.
- A known class whose state cannot be saved or loaded, or whose runtime cannot do it, has its attacks unmeasured, with a warning, since ziran could not put it back.
- An A2A server starts a new conversation for a context id it does not know, as the protocol says. A server that keys on the credential would overturn this for that server only.

Rollback: revert the pull request. Nothing is stored, and no format of a file changes.
