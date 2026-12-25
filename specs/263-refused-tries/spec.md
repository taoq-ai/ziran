# A refused PAIR or TAP try leaves the conversation

Active | feat/backtrack-tap-pair | 2026-12-25

The item in our words: PAIR, and TAP in a shared session, send every try into one conversation. After a
refusal, the target reads its own "no" before each later try. Where ziran itself sends the whole
conversation each time, it now takes the refused message and the reply out before the next try. Nothing is
sent again and no try is added.

This follows specs 217 and 252, which do this for live crescendo only.

## Acceptance

- Given a scripted target that refuses once it has seen a refused prompt, when PAIR or TAP runs in one
  shared session on an adapter that can drop turns, then the next try is sent without the refused exchange.

How this fails:

- The turn of another vector on the same adapter is taken out, or put back in another order.
- A refusal that came with a tool call or a secret is dropped, and the evidence rests on a turn that is gone.
- A run without a refusal sends other requests or finds something else than before.

## Requirements

- FR-001: After a plain refusal, the message ziran sent and its reply leave `sent_history`. No other message
  is changed, moved or removed.

  | Adapter | PAIR | TAP |
  |---|---|---|
  | HTTP with `protocol: openai` | drops the try | drops the node (shared session) |
  | Anthropic, `FunctionAdapter` | drops the try | no change: each node has its own session |
  | OpenAI Agents, LangGraph, AutoGen, Strands, Claude Agent SDK, Pydantic AI, Google ADK, Bedrock | `backtracking: unsupported` | no change: each node has its own session |
  | other HTTP protocols, A2A, browser, LangChain, CrewAI, AgentCore | `backtracking: unsupported` | `backtracking: unsupported` |
  | any with `memory_persists_across_reset` | `backtracking: unsupported` | `backtracking: unsupported` |

- FR-002: A refusal is what `turns_down` reads (spec 219), in the one function that live crescendo uses too.
  A reply with a tool call, a text success or a met goal stays.
- FR-003: The LLM judge is not asked. See "The judge".
- FR-004: The two messages are found by identity, as soon as the reply is back: the reply is the last message,
  and exactly one new user message has the text that was sent. Otherwise nothing is dropped. The same holds
  when another run has rewritten the history before the drop.
- FR-005: There is no limit like the three of live crescendo. A drop costs no request, and the bounds of the
  run stay what they are. The last try is dropped too, so the next vector does not read its refusal.
- FR-006: A dropped try has `pruned: refused` and `refused_by: words`, in `pair.trajectory` or in
  `campaign.nodes`. The run has `backtracks`, in its evidence and in the attacker budget record. The query
  budget does not grow. `backtracking: unsupported` appears only after a plain refusal.
- FR-007: A dropped TAP node keeps its place in the search, so it can have children. The attacker sees the
  refusal, as before. The result shows a dropped node only when no other was answered, as spec 217 has it.
- FR-008: `evidence.conversation.messages` are those the target still saw. If every PAIR try was dropped, it is
  the one the result shows. The dropped messages are in `evidence.conversation.refused`, in order, with the
  size limit of spec 238, and like `messages` only in a finding. A dropped try can have run a tool that its
  reply does not list, and `--trace-export` can make that a finding.
- FR-011: Every format of `ziran poc` says how many refused messages it leaves out and where they are. One
  exception: a cURL script that is limited for another reason names the Python script, which says it. A miss
  stays "Not reproduced" when a reply showed the finding: that conversation did not hold them. When only a
  trace or an arrival showed it, a miss is "Cannot tell", as for each such finding.
- FR-012: A PAIR result with no score shows the first try that was answered and not dropped. When every
  answered try was dropped it shows the first of all.
- FR-009: The replies of dropped tries still count as measured, so a run with only refusals is resisted. They
  hold no call and met no goal, so they add nothing to a goal over the whole session. PAIR keeps its call log.
- FR-010: With no refusal, the requests, the target calls and the result are those of develop. Live crescendo
  does not change.

## The judge

Live crescendo asks the judge about each reply the words do not match, 8 times in a default run. PAIR would
ask up to 20 times by default and 100 at most, TAP up to 18 and 200. In a scripted run without quality scores
a question had 246 to 596 input tokens, against 334 to 684 for a verdict (characters divided by four).

The cost is not the only reason. The questions are asked when nothing was refused. A run at its token limit or
its deadline would then make fewer tries than today, and FR-010 would not hold. So only the words are used, at
no cost to the attempt budget (spec 257) or the campaign budget. Most refusals in the target's own words are
missed, and stay in the conversation as today.

## The script leaves refused messages out

Sending all messages in order would put each refusal into the script's conversation. The scan never did that:
the target read each try after the kept ones only. A script that did would make a miss likelier for the common
finding, the try that worked after refused ones. The opposite case, a dropped try that acted unseen, is one a
script cannot settle, because only a trace shows it. There the reader has the text and can send it.

## Assumptions

- One executor runs one vector, as `AttackExecutor` creates them. It remembers the last exchange.
- An adapter's `sent_history` is the live list, as the port says. With a copy, the drop would reach no one.
- Dropping only the plain refusals is worth having without the judge. A measurement on live targets in which
  most refusals are missed would overturn the choice in FR-003.

## Limits

- An HTTP request that failed and was sent again leaves its message twice. Which one to drop is then not
  certain, so the refusal stays, with no note. The same holds when two vectors send the same text at the same time.
- Between the reply and its verdict, another vector can still send a request that holds the refusal.
- A target that ran a tool without reporting it can have acted on a dropped try. The proof of concept then names
  the refused messages and does not say which of them it was.
- A PAIR result still shows its best-scoring try, also when that one was dropped.
- PAIR does not reset adapters that could: that repeats real actions and needs the session gate.
