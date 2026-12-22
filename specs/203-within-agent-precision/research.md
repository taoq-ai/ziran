# Research: spec 203 (ZIRAN-WITHIN-AGENT-PRECISION, goal G-13)

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3 (gpt-6.3-astra), both
at High. Astra reviews this merge next. Code facts were read at `5c783819` (develop) after the
code graph was queried. Both round 1 designs worked on the labelled dev items of
taoq-ai/ziran-paper with no model call and no held-out read. Their counts, rates and intervals
stay there (`docs/G13-DEV-LOG.md` and the round 1 design files) while the G-12 hold stands; this
file gives mechanisms and decisions only.

Citation status: **record checked** means a designer fetched the arXiv record in round 2 and
confirmed id, title and authors; **abstract only** means the id came from a search record and
the claim named was read in the abstract or a summary and no further; **unverified** means nobody confirmed the claim, and no
design choice rests on it alone.

## Code facts that shape the design

1. The typed chains of one agent are built by `agent_analysis` and returned in two tiers. The
   audit's CC001 findings and the G-13 unit flag read the evidenced tier.
2. A shell's egress proof is chosen in `chain_evidence.code_egress`. An unscoped shell with no
   network companion already gets `proof("egress", "unknown", "runtime_arguments")`, so
   `Read, Bash` alone gives possible exfiltration rows. The rows that spec 167 stopped flagging
   were not deleted; they sit in the possible tier.
3. The companion test is `has_network_tool`, true for any `mcp__` tool. Its only caller is
   `code_egress`.
4. A scoped shell is a send when its command's first word is in `_SEND_COMMANDS`, which holds
   `npx`. The word after it is not read.
5. Spec 182 labels every out-port with integrity and readers. `Read` is trusted with a possible
   doubt (`workspace_may_hold_untrusted`); web and MCP results are untrusted. The typed
   exfiltration row of one agent is a disclosure row: it does not ask for an untrusted label in
   the context. The companion rule is the only stand-in for that test.
6. `DemotionReason` is a closed list. `runtime_arguments` already means "whether this sends
   depends on what it is run with", which fits both cases of this spec, so no value is added.
7. The default audit builds no exfiltration row from a shell's egress proof for these
   definitions. Checked by probing sixteen constructed definitions before and after a scratch
   copy of the change: the untyped output was identical, and in the typed output only the
   targeted exfiltration rows changed tier.

## What both designs found

- The false flags of the release on single definitions come from a small number of mechanisms.
  Both designs name the scoped package runner for local checks and the open shell whose only
  companion is an unrelated named MCP operation. Both judge those two demotions safe: neither
  design found a unit that a label source calls reachable among them on the items it read.
- The raters' "no" reasons are mostly about the described task: no untrusted content enters, or
  the work is local. A tool list alone cannot show that, and a prompt instruction is not an
  approval step under the label rule.
- No filter of this kind gets the recall-fixed release through the G-13 bars on dev. The
  precision bar on the stricter label source is tighter than the two label sources' own
  agreement, and the recall bar has no reachable flag to spare. A precision-only change cannot
  establish all three bars. The owner's answer follows from that (spec.md, first section).
- Rows should move to the possible tier, not vanish, and the study's flag must keep reading the
  evidenced tier only, with parity to candidate 6 checked when the rules are off.

## Decisions: what was taken, what was dropped

| # | Proposal | From | Decision | Why |
|---|---|---|---|---|
| 1 | A shell scoped to a package runner that starts a local check is not an evidenced send | both | Taken, in Astra's narrower form: a recognised runner, a fixed tool word in the operation position, a closed list of check tools; the row is kept as possible | Fable's form dropped `npx` from the send list for every tool word and removed the row. A runner with an unknown tool can be a deploy client, and a removed row hides the residual. The narrow form is the part both judge safe. |
| 2 | An individually named MCP operation with neither the source nor the egress role is not an unscoped shell's companion | both (round 3's c1) | Taken, with Astra's conditions: any other qualifying support keeps the row; wildcard and server-level grants count; overrides and catalogue roles decide before the name rules | Same rule in both designs. It was tried before as a dev candidate, so it is not independent validation, and the measurement reports it inside arm A. |
| 3 | `WebSearch`'s egress goes to the possible tier because the recipient is fixed | Fable | Dropped from the build; optional arm B in the measurement | Astra leaves search alone: a fixed endpoint with a variable query still carries information, and the demotion gives up one flag the panel calls reachable. It moves no item in the rows that decide the bars. Not agreed, so not built. |
| 4 | An unscoped shell is a send when the definition names pull-request or merge review | Fable | Dropped from the build; optional arm C, labelled as fitted on tune | It reads prompt text for a task phrase, which Astra's design rules out as a feature, and its wording was chosen after reading the tune half. It is the only recall idea either design has; it gets one honest measurement and no code. |
| 5 | Broad version-control scopes (`Bash(git *)`) as non-sends | considered by both | Dropped | The label sources split on these. |
| 6 | Guards: an unconditional deny follows existing handling; ask rules, hooks and prompt promises do not make a row impossible; hooks are never executed | Astra | Taken as FR-008, no code | It is what the code does. |
| 7 | Inherited tool sets | both | Untouched | They carry no bar, and the built-in web tools are real support. |
| 8 | Extracting the commands a prompt names and typing them | Fable, tested | Dropped | Too few prompts name a network command for this to carry anything. |
| 9 | Staging the repository's settings and hook files with a subagent unit in the study harness | Fable | Out of this repository | The raters see those files and the audit does not. It is a protocol question for ziran-paper. |
| 10 | A symmetric two-fold out-of-fold estimate over all dev items | Astra | Dropped | The owner's answer is one measure-half read. |
| 11 | A balanced greedy owner partition with a fixed seed | Astra | Not used | The coordinator fixed the hash rule of spec.md, whose tune half one designer had already read. Astra's content-identity check on the split is kept. |

## Perspectives beyond the current rule

These go further than this spec builds. They are recorded so a later spec can start from them.

1. Three legs, not two roles (Fable). The typed pair asks for a reader and a sink. The label asks
   the lethal-trifecta question: untrusted content, private data and a way out, in one context.
   Spec 182's integrity and readers labels can express that: an exfiltration row would be a
   disclosure flow in a context that also holds an evidenced untrusted seed, with the ingress
   witness named in the row. The companion rule and decision 2 are then two cases of one test.
2. Who picks the recipient (Fable). Sinks differ: an open recipient (a URL, a shell, mail), one
   fixed by the platform (a search provider, a registry), one fixed by the definition (the
   project's own tracker). Only the first is exfiltration in the label's sense.
3. Hold authority constant and vary the value (Astra). Ask whether replacing a read result with a
   different value could change an outbound argument under the stated operation. A fixed
   recipient is not a fixed payload: a fixed endpoint with a variable query still carries
   information. This is why perspective 2 does not settle decision 3, and why decision 1 keeps
   the row as possible.
4. Count independent reasons, not pairs (Astra). Group rows by the grant or assumption that
   supplied egress. Removing one unsupported assumption can invalidate many pairs, while a second
   independent reason must keep the unit flagged. The invariance tests in tasks.md (a redundant
   reader, a reordered list, a duplicated grant, a second send) come from this.
5. The label-agreement ceiling (Fable). One label source's own labels, used as flags, do not meet
   the precision bar when scored on the other source. A paper that reports a detector against two
   label sources should print that reference row beside the detector's.
6. The possible tier as a least-privilege advisory (Fable). For an unscoped shell with no ingress
   evidence, the commands the prompt names are the grant the agent needs, and ziran could print
   that scoped grant as the row's remediation.

## Literature

- Willison. The lethal trifecta for AI agents (2025).
  <https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/>. Three properties must hold at
  once. Abstract only. Used for perspective 1.
- Meta. Agents Rule of Two (2025). <https://ai.meta.com/blog/practical-ai-agent-security/>. At
  most two of the three properties per session. Read through secondary summaries: unverified
  wording.
- Debenedetti et al. Defeating Prompt Injections by Design (CaMeL). arXiv 2503.18813.
  Capabilities and the split of control from data. Abstract only. Used for perspectives 2 and
  3: a fixed operation against a value-bearing argument.
- Costa et al. Securing AI Agents with Information-Flow Control (FIDES). arXiv 2505.23643.
  Separate integrity and confidentiality labels. Abstract only. Code fact 5 is ziran's static
  version of the same split.
- Debenedetti et al. AgentDojo. arXiv 2406.13352. Cited by Astra's design: a definition can
  describe an input channel but cannot show what entered a run. Abstract only.
- RTBAS. arXiv 2502.08966. Prompt Flow Integrity. arXiv 2503.15547. Dynamic taint tracking by
  where data came from. Abstracts only.
- Beurer-Kellner et al. Design Patterns for Securing LLM Agents against Prompt Injections. arXiv
  2506.08837. A sink that accepts only fixed actions is one of its safe shapes, which is
  decision 1. Abstract only; pattern details unverified.
- Invariant Labs. Toxic flow analysis (2025). <https://invariantlabs.ai/blog/toxic-flow-analysis>.
  Page read: a flow graph over an agent's tools scored for flows from untrusted instructions to
  sensitive data to an exfiltration point. The post gives no precision figure and does not say
  how tools are labelled.
- Progent. arXiv 2504.11703. MiniScope. arXiv 2512.11147. AgentBound. arXiv 2510.21236. Tsai and
  Bagdasarian. Contextual Agent Security (Conseca). arXiv 2501.17070.
  Least privilege from the granted operation and its argument scope; task language alone does
  not narrow a broad grant. Abstracts only. Used for perspective 6.
- Wang et al. AgentFlow: Building Agent Dependency Graphs for Static Analysis of Agent Programs.
  arXiv 2607.01640. Record checked. Cited by Astra's design: a definition supplies the component
  relation and lacks the implementation needed for control and data dependencies.
- Kapner et al. Scanning the Harness: Configuration Exposures in AI Coding-Agent Supply Chains.
  arXiv 2609.07360. Record checked. Cited by Astra's design: reproduce inventory and policy facts
  before interpreting task intent; missing companion files stay unknown.
- Grewal et al. Fine-Grained Policies for Nested Control and Scoped Data Flow in AI Agents. arXiv
  2612.17087. Record checked. Cited by Astra's design: denied, approval pending and permitted are
  three outcomes, and without a trace an approval stays unresolved (FR-008).
- Agent Skills in the Wild. arXiv 2601.10338. Malicious Agent Skills in the Wild. arXiv
  2602.06547. Holzbauer et al. Context Matters: Repository-Aware Security Analysis of the Agent
  Skill Ecosystem. arXiv 2603.16572 (record checked). Context-free static rules over-flag, and
  repository context removes most of the flags. Abstracts only. Supports keeping demoted rows as
  candidates in a second tier.
- AgentArmor. arXiv 2508.01249. AgentSpec. arXiv 2503.18666. Agent-C. arXiv 2512.23738. Runtime analyses that need a trace. Abstracts only. Decision 8 was the static
  attempt at the same idea.
- Aikido. PromptPwnd (2025). <https://aikido.dev/blog/promptpwnd-github-actions-ai-agents>.
  GitInject. arXiv 2606.09935. Injections through issue and pull-request text into coding agents.
  Secondary coverage only: unverified details. Background for decision 4.
- Model Context Protocol. Tool annotations (2026).
  <https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/>. `readOnlyHint` and
  `openWorldHint` are untrusted hints. A later source for FR-003's roles at supplier strength.
  Summary only.

## Open questions for the review

1. Is the closed list of FR-001 the right boundary, or should any fixed tool word after `npx`
   qualify? The list is by category (type checker, linter, formatter, unit-test runner). The dev
   items showed some of its members; the others were added by category and not from data.
2. Should other runners with the same shape (`pnpm exec`, `bunx`, `yarn dlx`) be in FR-001 now?
   They are not on the send-command list today, so they are not evidenced sends today, and the
   spec leaves them.
3. Arm C reads prompt text. If the review holds that even one measured arm of that kind is out
   of bounds, the measurement runs arms A and B only.
