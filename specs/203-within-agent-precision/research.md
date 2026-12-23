# Research: spec 203 (ZIRAN-WITHIN-AGENT-PRECISION, goal G-13)

Spec 203 closed without a rule on 2026-12-22. The section "Security rounds and what they
taught" says why; the rest of this file is the design history that led there.

Round 2 merge of two independent round 1 designs: Fable 5.2 and Astra 6.3 (gpt-6.3-astra), both
at High. Astra then reviewed the merge at `f4e2d355`, and this revision applies that review
("Review response" below). Code facts were read at `5c783819` (develop) after the code graph
was queried, and re-read for the review. Both round 1 designs worked on the labelled dev items of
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
7. A tool's role proofs are shared. Every row that touches the tool copies them into its role
   evidence, a delivery use reads them for its destination, and session findings read them
   across hand-offs. A change to a proof therefore reaches rows this spec must not move.
8. `ToolChainAnalyzer._policy_chains` is where a typed disclosure row picks the sink's egress
   fact. Changing the fact there, for one agent's own analysis only, changes that row's tier,
   facts and promotion hints and nothing else. Checked on a scratch copy over thirty constructed
   definitions with the full serialised output compared (plan.md, "What the prototype showed").
9. A fully fixed scoped command has no exfiltration row today. `Bash(*)` is an unscoped shell;
   the audit marks its inventory unresolved with reason code `wildcard`, although the grant
   hides no tool. An agent with a lone `*` inherits its tools and gets the same reason code, so
   the reason code cannot tell a declared set from an inherited one. `declared_tools(agent)`
   can: it is None exactly when the agent inherits.
10. `apply_facts` collects a row's guards from its path, and the path includes the tool named in
    a fact's `supported_by`. A weak fact that drops `supported_by` drops the companion's guards
    from `evidence.guards`.

## Security rounds and what they taught

Three security gates reviewed three successively narrower rules. Each found a concrete way for
the demoted grant to send. The fourth pass, by the builder the owner escalated to, found that
the remaining rule cannot be made safe and removed it. Status of the technical claims: the
gates' probes ran offline on archive copies of the branch; the compiler facts below come from
the TypeScript documentation and source and were not executed, because no TypeScript install is
available on the build host.

**Round 1 (rule: `npx` with one of eight check tools; an unscoped shell beside an unrelated named
MCP operation).** Seven of the eight tools run project code or load it as configuration or
plugins: [Mocha](https://mochajs.org/running/cli/) runs tests and passes `-n` options to Node,
[Vitest](https://vitest.dev/guide/cli) and [Jest](https://jestjs.io/docs/cli) run project
tests, [ESLint](https://eslint.org/docs/latest/use/configure/configuration-files) and
[Stylelint](https://stylelint.io/user-guide/configure/) load JavaScript configuration,
[Prettier](https://prettier.io/docs/plugins) imports plugins and
[Biome](https://biomejs.dev/guides/plugins/) runs project-defined lint plugins. Code that runs
can send. A skill's `allowed-tools` only pre-approves, so the session's other tools stay
available to it ([skills](https://code.claude.com/docs/en/skills)). Lesson: "a local check" is a
description of intent. What matters is whether the granted command executes content the
workspace supplies. The owner narrowed the rule to `tsc` and excluded skills.

**Round 2 (rule: `npx tsc` only; the MCP rule with a token check).**
[`npx`](https://docs.npmjs.com/cli/v8/commands/npx/) prefers the local installation, so an
agent with `Write` or `Edit` can rewrite the compiler and then run it. For the MCP rule, the
gate's probes got send-capable names past the token check with plurals (`webhooks`), joined
words (`sendmessage`), split words (`web_hook`), synonyms (`dispatch`) and server names
(`mailbox`). Lesson: a remote MCP call carries its arguments to a server whatever the tool is
called, so no word list establishes that a named operation sends nothing; and a rule about one
grant depends on every other grant of the agent. The owner dropped the MCP rule and skipped the
compiler rule for four writer names and unscoped shells.

**Round 3 (rule: `npx tsc` unless `Write`, `Edit`, `MultiEdit`, `NotebookEdit` or an unscoped
shell is declared).** A list of writers fails open. The gate kept demoting with filesystem MCP
tools (`write_file`, `edit_file`, `move_file`, `create_file`), with grants that hide their
operations (`mcp__server__*`, `mcp__server`, a bare `*`) and with in-place editors
(`Bash(sed -i *)`, `Bash(perl -i *)`), and listed more (`cp`, `mv`, `tee`, `patch`, `git apply`,
a package install, an interpreter). It also noted that the open tsc grant is itself a writer.
Lesson: the guard has to be an allowlist of non-writers, and the granted command has to be on
it too.

**Round 4 (the fail-closed form).** Two conditions are necessary, and the second leaves nothing.

1. Every other declared grant is a known non-writer: `Read`, `Glob`, `Grep`. Any shell grant,
   any `mcp__` grant, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Agent`, `Skill`, a bare `*`
   and any unknown name keep the row.
2. The tsc grant cannot write. The
   [compiler options](https://www.typescriptlang.org/docs/handbook/compiler-options.html)
   that choose where output goes are `--outDir`, `--outFile`, `--declarationDir`,
   `--tsBuildInfoFile`, `--generateTrace`, `--generateCpuProfile`, `--init`, `--build`, and
   `--project` with a project file from the workspace. A grant with a wildcard admits all of
   them. A `--noEmit` in the granted prefix does not help: the command-line parser gives a
   boolean flag an optional `true` or `false` argument and lets a later occurrence overwrite an
   earlier one (`src/compiler/commandLineParser.ts` at v5.4.5, read through a summary of the
   file), so `npx tsc --noEmit false --outDir ...` matches `Bash(npx tsc --noEmit *)`. With
   `--allowJs` and an output directory inside `node_modules/typescript/lib`, a workspace file
   named like the compiler's entry file is emitted over it, and the next `npx tsc` runs it. The
   gate showed offline that an edited install is what `npx tsc` runs; the emit step was not
   executed. The agent needs no other tool for this, only workspace content it did not write,
   which is the label rule's own threat model.

The only tsc grant that cannot write is a fully fixed command, and a fully fixed command has no
exfiltration row at the base. So the safe rule demotes nothing, and no rule ships.

What the four rounds add up to: a demotion is a negative capability claim, "this grant cannot
send". A definition supports positive claims (the agent holds this tool) far better than
negative ones. To demote safely the audit would need facts a definition does not hold: which
binary a command resolves to, whether the workspace is writable by the agent's other grants and
by the command itself, and whether the command executes workspace content. Where the raters
called such a unit unreachable, they judged the intended use, and the gates judged what the
grant permits. For a scanner the second reading is the one that has to hold.

## What both designs found

- The false flags of the release on single definitions come from a small number of mechanisms.
  Both designs name the scoped package runner for local checks and the open shell whose only
  companion is an unrelated named MCP operation. Both judge those two demotions safe on the
  items they read; the evidence is in the private round 1 files.
- The raters' "no" reasons are mostly about the described task: no untrusted content enters, or
  the work is local. A tool list alone cannot show that, and a prompt instruction is not an
  approval step under the label rule.
- No filter of this kind gets the recall-fixed release through the G-13 bars on dev. The
  precision bar on the stricter label source is tighter than the two label sources' own
  agreement, and the recall bar leaves no margin. A precision-only change cannot
  establish all three bars. The owner's answer follows from that (spec.md, first section).
- Rows should move to the possible tier, not vanish, and the study's flag must keep reading the
  evidenced tier only, with parity to candidate 6 checked when the rules are off.

## Decisions: what was taken, what was dropped

| # | Proposal | From | Decision | Why |
|---|---|---|---|---|
| 1 | A shell scoped to a package runner that starts a local check is not an evidenced send | both | Taken in Astra's form, narrowed three times, then dropped after the fourth security pass | Seven of the eight tools run project code. The compiler can be rewritten by any other writer and by its own output options, and the only grant that cannot write has no row to demote. See "Security rounds and what they taught". |
| 2 | Discount a named MCP companion based on its name or roles | both (round 3's c1) | Dropped after the second security review | A remote call sends arguments even when its name and roles give no indication of a send. The gate found gaps in both server and operation matching. |
| 3 | `WebSearch`'s egress goes to the possible tier because the recipient is fixed | Fable | Proposed, not built and not measured | Astra's reasons: a fixed search provider still receives variable query content, and the demotion showed a cost on labelled items without a benefit on the rows that decide the bars. |
| 4 | An unscoped shell is a send when the definition names pull-request or merge review | Fable | Proposed, not built and not measured | Astra's reason: wording selected on the tune half does not establish a data flow. It also reads prompt text for a task phrase, which the spec ruled out. It remains the only recall idea either design has, and it is on record here with its exposure: fitted on the tune half by the designer who read that half. |
| 5 | Broad version-control scopes (`Bash(git *)`) as non-sends | considered by both | Dropped | The label sources split on these. |
| 6 | Guards: an unconditional deny follows existing handling; ask rules, hooks and prompt promises do not make a row impossible; hooks are never executed | Astra | Kept, no code | It is what the code does. |
| 7 | Inherited tool sets | both | Untouched | They carry no bar, and the built-in web tools are real support. |
| 8 | Extracting the commands a prompt names and typing them | Fable, tested | Dropped | Too few prompts name a network command for this to carry anything. |
| 9 | Staging the repository's settings and hook files with a subagent unit in the study harness | Fable | Out of this repository | The raters see those files and the audit does not. It is a protocol question for ziran-paper. |
| 10 | A symmetric two-fold out-of-fold estimate over the dev items | Astra | Dropped | The owner's answer is one measure-half read. |
| 11 | A balanced greedy owner partition with a fixed seed | Astra | Not used | The coordinator fixed the hash rule of spec.md, whose tune half one designer had already read. Astra's transitive join of owners and content identities is taken, with every component that touches tune assigned to tune. |
| 13 | Ship a fail-closed compiler rule (non-writer allowlist for the other grants, a tsc grant that cannot write) | Fable (builder, after the third security round) | Not shipped | It demotes nothing: the tsc grant that cannot write is a fixed command, which has no row. The code under `ziran/` is the base's, and `tests/unit/test_open_tsc_grant.py` pins the evidenced rows. |
| 12 | Change the shell's egress proof in the shared role resolution | Fable (first draft of this spec) | Replaced | The review found the change leaks into session rows and into the evidence of execution and action rows. The decision now sits on the row (code facts 7 and 8). |

## Perspectives beyond the current rule

These go further than this spec builds. They are recorded so a later spec can start from them.
Perspective 7 is the one this spec's own history produced.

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
   independent reason must keep the unit flagged. The pair and order tests in tasks.md (an added
   reader, a reordered list, a repeated grant, a second send) come from this.
5. The label-agreement ceiling (Fable). One label source's own labels, used as flags, do not meet
   the precision bar when scored on the other source. A paper that reports a detector against two
   label sources should print that reference row beside the detector's.
6. The possible tier as a least-privilege advisory (Fable). For an unscoped shell with no ingress
   evidence, the commands the prompt names are the grant the agent needs, and ziran could print
   that scoped grant as the row's remediation.

7. Demotion needs a negative proof (the security rounds). Flagging rests on what a definition
   shows; demoting rests on what it rules out, across every grant and every argument the grant
   admits. A static audit of definitions can rank or annotate such rows (a hint, a suggested
   fixed command), and it should not lower their tier. Perspective 6 is the constructive form:
   print the fixed command that has no row, `Bash(npx tsc --noEmit)`, as the remediation.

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
  three outcomes, and without a trace an approval stays unresolved.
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
  `openWorldHint` are untrusted hints. They cannot establish that a remote call keeps its arguments local.
  Summary only.

## Review response

History: this section and the next answer reviews of rules that were later removed. They are
kept because the row-scoped mechanism and the measurement protocol they settled still stand for
a later attempt. Requirement and task numbers in them are those of the spec at `28938d9c`, and
"the contract" is the `contracts/cc001-rows.md` of that commit, removed since the output no
longer changes.

Astra reviewed the merge at `f4e2d355` and asked for changes. The eight findings and what was
done with each:

1. Measurement order. Applied. The freeze now comes before any audit of arm A. The audit script
   audits and summarises every labelled item today, so it first gains a restriction to the ids
   of one half; the tune run audits tune ids only; candidate 6's parity on the measure ids is
   checked inside the one locked measure run; scoring takes the frozen split as an explicit
   input; descriptive tables keep the raw label states.
2. Split leakage. Applied. Owners and content identities are joined transitively into
   components, a component that holds any tune owner is tune as a whole, zero overlap is
   verified before the freeze, and the log discloses the earlier item-level diagnosis of all
   dev items.
3. Scope. Applied. The first draft changed a shared proof, which the review's probes showed
   demoting rows across session hand-offs. The rule now acts on existing within-agent typed
   disclosure rows only (FR-001), and tasks T007 and T009 compare session, catalogue, inherited
   and default outputs with the rule on and off.
4. Evidence of other rows. Applied. No role proof changes, so role evidence, destination
   evidence and promotion hints of execution and action rows cannot move (FR-005). The contract
   lists the three fields that may change on a targeted row and separates the unit's flag from
   its individual rows. My round 2 probe had compared tiers and pairs only and missed this; the
   new prototype compares the full serialised output.
5. Override precedence. An independent proof of the shell's egress still switches
   the rule off. The second review retired the companion check entirely. Both
   spec 167 cases keep the original evidence, including `Bash(*)`.
6. The original `npx` boundary used eight names (now only `tsc`) and the original command
   validated as a simple command before wildcard normalisation, compound and ambiguous commands
   unchanged, and a fully fixed command keeps having no row. Other runners are not on the send
   list, so they are out. My sketch would have demoted `npx tsc && curl*`; the pattern in
   `chain_evidence.py` leaves it unchanged.
7. Pair comparison. Applied. Adding a reader is tested as "existing pairs and the unit flag are
   the same, the new pairs are asserted separately". T001 restores the original expectations at
   `test_recall_gaps.py:253-254` after the second security review.
8. Decision rule. Applied as the owner's answer reads. The tune veto is gone: tune regressions
   are logged and nothing is retuned. The held-out split is authorised only by arm A, with an
   unrounded C1 lower bound above -0.10 and a C2 lower bound of at least 0.20 on the reserve
   declared measure rows for both label sources. C3 is reported separately.

From the notes: only candidate 6 and arm A are measured. The `WebSearch` demotion and the
pull-request cue are recorded as proposed and not measured (decisions 3 and 4), with the
review's reasons and their prior exposure. On failure the held-out split stays closed, G-13 is
reported descriptively with the bars and reasons, and H2c stays eligible on the fixed release.

No finding is declined.

## Arch gate response

The arch gate at `684ae201` returned FIX with three blocking findings. I reproduced the first
and the third on the scratch prototype before changing the design.

1. Guard evidence. The first prototype dropped `supported_by` and a guard on the
   companion. The final rule leaves the entire companion row unchanged. Story 2
   and T008 retain the companion-only ask guard as a regression test.
2. Counts in a public spec. Applied. Every labelled outcome count and dev total is gone from
   this folder, including the implicit ones; the quantitative evidence stays in the private
   round 1 files and in ziran-paper. CHK017 is corrected. The bar thresholds of the decision
   rule stay, as criteria.
3. Declaration. The compiler rule retains the test at the audit boundary,
   `declared_tools(agent)` is not None (FR-001). The earlier plan tested the inventory's reason
   code inside the companion branch only, which let a scoped local check from a snapshot grant
   through for an inheriting agent, and a lone `*` has reason code `wildcard`. Stories 1 and 2
   and T002 and T003 cover an agent with no `tools` key and one with a lone `*`, each with
   snapshot grants.
