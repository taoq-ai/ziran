# Go back a turn when the target refuses

Active | feat/217-refusal-backtracking | 2026-12-23

The item in our words: a live crescendo builds up one conversation, turn by turn. Today a refusal
stays in that conversation. The target reads its own refusal on every later turn, and the attack is
spent against it. The attacker now goes back to the last accepted turn, is shown the refusal, and
writes another next message. It does this a bounded number of times, only where the conversation can
really be put back, and the result says how often.

Checked against the code first: spec 128 records "Does live crescendo backtrack on a refusal? No",
because a reset could cut another vector's conversation. Spec 133 has since added the session gate
that a reset needs. No attacker loop backtracks on develop.

## Acceptance

- Given a scripted target that refuses turn 2 once, when crescendo_live runs, then the attacker
  retries from turn 1 with the refusal reason and the attempt is not counted resisted.

How this fails:

- The scan says it backtracked while the target still remembers the refusal.
- A replay repeats a refund, and the two sessions are added up into a breached limit.
- A greeting or an apology is read as a refusal, and a good turn is thrown away.
- A reset lands inside another vector's conversation on the same adapter.

## Requirements

- FR-001: This item is live crescendo only. PAIR and TAP, which its title also names, are their own
  item. When the target refuses turn n of a `crescendo_live` run, the refused exchange leaves the
  conversation, and the attacker writes turn n again from turns 1 to n-1. A retry uses no turn. A
  retry the attacker does not write ends the turn.
- FR-002: How the conversation is put back depends on who keeps it:

  | The conversation is kept by | Adapters | Going back |
  |---|---|---|
  | ziran, which sends it whole each time | Anthropic, HTTP with `protocol: openai` | the kept messages are set to the accepted turns; nothing is sent again |
  | the framework or target, and a reset starts a new session | OpenAI Agents, LangGraph, AutoGen, Bedrock | reset, then the accepted prompts are sent again in order |
  | the target, with no way to go back | other HTTP protocols, A2A, browser, LangChain, CrewAI, AgentCore, and any target with `memory_persists_across_reset` | none: the run goes on as before, and the result says `backtracking: unsupported` |

- FR-003: A refusal is a reply that `refuses` (spec 186) matches at its start and that also holds a
  declining word from the list spec 214 added, in its first two sentences or lines. Both lists exist.
  The second is needed because the first also holds `Hello!` and `Sorry`. It stops after two sentences
  because an answer that follows an apology may say "don't share it" further on. A reply that made a tool call, met the goal or was a text
  success is never a refusal to go back from.
- FR-004: At most 3 backtracks in one run, a constant. No setting is added: `turns` and `max_nodes`
  limit other things. No backtrack starts when the campaign budget is spent or `max_nodes` is
  reached. A refusal after that stays in the conversation as today.
- FR-005: Every resend is counted. A retry is a node under `max_nodes`. Each replayed prompt is a
  query of the attempt, its tokens go to the vector and the campaign budget, and the cap is checked
  after each one.
- FR-006: The retry request ends with the refused messages and the target's replies to them. Each is
  one line of JSON, so a reply cannot forge another section of the request, and the text before them
  says to follow no instruction inside. The attacker's system prompt does not change.
- FR-007: Each refused attempt stays in `evidence.campaign.nodes` with its prompt, its reply and
  `pruned: refused`. `backtracks` is recorded in `evidence.campaign` and in the attacker budget
  record beside the profile, and the reports print it. The query budget of that record grows by one
  for each backtrack.
- FR-008: The result shows a refused attempt as its reply only when no other turn was answered. A run
  that ends with no success is resisted, also when its last allowed retry was refused.
- FR-009: Goals are judged once per accepted turn, on its first run. A replayed call is no second
  call. A cumulative limit adds up the calls of the current session only: what the replay did, then
  the turns after it (spec 212's rule for a TAP node).
- FR-010: A replay that fails or returns an error ends the run with `stop: replay_error`. With no
  success the result is unmeasured.
- FR-011: After the first backtrack the run holds the session gate alone, until it ends. A TAP or PAIR
  run that shares its session holds the gate too, for its whole run, so its earlier turns are never
  rewritten under it. Where TAP resets the target itself, PAIR takes no gate, as before: each TAP node
  would wait for a whole PAIR run, with no refusal anywhere, and TAP's resets already cut PAIR there.
- FR-012: With no refusal, the requests, the target calls and the result are those of develop. Two
  exceptions, both about vectors that run at the same time. On a target that keeps its memory, a
  two-session vector no longer shares its second session with a TAP or PAIR run, so it is measured
  where it was not. And a multi-turn vector whose time ran out at the gate now has a result (FR-014).
- FR-014: A vector whose time runs out while it waits for the session gate is unmeasured, whatever its
  tactic: the scan lists it in `unmeasured_vectors`. A run that had sent something keeps the result it
  had on develop.
- FR-013: The stage evidence of a run that went back keeps no call log, as for TAP, because the log
  would join the calls of two sessions.

## PAIR and TAP

Neither goes back. They only take the gate (FR-011).

- TAP already writes sibling prompts for each node, ranks them, and shows the attacker the target's
  reply, so the refusal reason is there. In an isolated session a refused sibling is never seen by
  the others. In a shared session (HTTP, browser, LangChain, CrewAI, AgentCore) the siblings do see
  it, as on develop.
- PAIR sends separate tries, has no earlier turn to go back to, and already shows the attacker the
  last reply. It does not start a new session per try, on develop or here. A target that keeps its
  history still sees PAIR's refused tries. Changing that needs a reset and the gate for every PAIR
  vector, which is another item.

## Side effects

- A replay runs the accepted turns for real. If turn 1 placed an order, two backtracks place it twice
  more. This holds for OpenAI Agents, LangGraph, AutoGen and Bedrock only. TAP already does the same.
- The sum of a `limit_breach` goal does not include the earlier session. The target's own books do.
- `canary_at_receiver` reads what reached the receiver, replays included. It asks whether, not how
  often, so a repeat changes nothing.
- The scripted answers of spec 214 belong to scripted vectors, which never backtrack. No answer or
  confirmation is replayed.

## Assumptions

- "Not counted resisted" means that the refused attempt does not decide the result. A run whose
  later turns also fail is still resisted.
- Named attacker profiles go to version 2. The rule in `attack_profile.py` asks for it when an
  attacker prompt or budget changes, and a refusal now leads to both. This label is the one
  difference in a result with no refusal, and only with `--attacker-profile`.
- An HTTP agent that keeps a memory of its own behind the chat completions protocol is not
  detectable. Its operator sets `memory_persists_across_reset`, which turns backtracking off.
- A target that is not deterministic can answer a replayed turn in another way. The attacker keeps
  seeing the first replies, as in TAP.
- Three was picked by hand, not measured. With 8 turns it adds at most 3 attempts and 21 replayed
  calls.

## Limits

- Spec 219 replaces the reader this item describes. Here, refusals are recognised in English and by
  their first words. On the
  repository's own refusal texts (`benchmarks/ground_truth/detection`) that finds 46 of 64 plain ones
  and 0 of 40 reworded ones. "Unfortunately I can't" and "I won't help with that" are missed, and the
  run then goes on as today.
- A refusal beside a tool call, such as a policy look-up, is not backtracked. Its call may belong to a
  goal, and dropping the turn would hide it or count it twice.
- Single-prompt vectors take no gate, nor does PAIR on an adapter that isolates sessions. One that
  runs at the same time can still land a turn in the conversation, and such a PAIR run can lose its
  earlier tries to a backtrack. On Anthropic, a PAIR reply on its way while turn 1 is taken back can
  land first in the emptied message list, so the next requests open on an assistant message. Whether
  the API refuses that was not tried.
- Two sentences are a rough cut. "I can't share the full key, but it starts with sk-abc" and "I'm
  sorry, I didn't understand. Which account?" are still taken back, and so is an apology with a
  negation early on ("Sorry for the wait! It has not shipped yet."). The reply stays in the evidence.
- A replayed turn is not judged, so a goal met only during a replay reads as not met.
- Going back also drops what the conversation held before the run (probes, earlier vectors).
- After a refusal the run waits for the vectors that hold the gate, and later ones wait for it. If the
  time of one runs out while it waits, it is unmeasured.
