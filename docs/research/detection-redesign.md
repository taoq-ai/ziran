# Redesigning ziran's detection and exploitability assessment

!!! note "Design note"

    This note explores proposed designs. For shipped behaviour, see the
    [how-to guides](../guides/scanning-agents.md).

Research note, December 2026. Scope: every kind of agent ziran loads, not one framework. This note collects what academic work on information flow, program analysis, attack graphs, calibration and adaptive red-teaming offers ziran's static detection of dangerous tool chains and its assessment of how exploitable a finding is. Each recommendation is turned into a work item.

Conventions used in this note:

- The current behaviour was checked against the `develop` branch: `ziran/infrastructure/adapters/`, `ziran/application/knowledge_graph/`, `ziran/application/static_analysis/` and `ziran/application/agent_scanner/`.
- Papers were read in full text. A number quoted from a paper is what that paper measured.
- "Expected" and "inference" mark reasoning in this note that has not been measured.
- A paper is called peer-reviewed only where its venue was confirmed; the rest are called preprints.

## 1. Summary

### Where ziran stands

ziran collects tool inventories from many sources:

| Source | What ziran loads |
|---|---|
| In-process framework adapters | LangChain, LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Anthropic SDK |
| Cloud agent adapters | Amazon Bedrock Agents, Bedrock AgentCore |
| Browser adapter | browser targets |
| HTTP adapter with protocol handlers | REST, OpenAI-compatible, SSE, WebSocket, A2A, MCP via `tools/list` |
| Static parsing of client definitions | Claude Code subagents and skills, plus tool names from other coding clients mapped by `CLIENT_ALIASES` |
| Static analysis | Python source, and MCP `tools/list` metadata |
| Trace ingestion | production traces |

Most adapters already return each tool's description and parameter schema in `AgentCapability` (`description`, `parameters`). The MCP handler, for example, copies `description` and `inputSchema` from `tools/list`.

Detection then throws most of this away:

- Typing uses names only. `role_typing.tool_roles` and `chain_roles` type a tool from its id alone: the first read or write verb, plus shell and publish rules.
- The tool graph is complete. `ToolChainAnalyzer` pairs every source with every sink over a complete graph of co-resident tools. It detects that the capabilities coexist; it does not check whether data can flow between them.
- Guards are ignored. One adapter attribute (`requires_confirmation` on LangChain tools, recorded as `requires_permission`) is the only guard ziran reads. Approvals, interrupts, guardrails, permission rules, sandboxes and allow-lists are invisible.
- Unknown tool sets are dropped. Examples: a Claude Code agent that inherits its parent session's MCP servers; a framework agent whose toolkit is loaded at run time. They are left out of the chains instead of being modelled as unknown.
- The hybrid LLM classifier sees names only.

An internal evaluation on labelled agent definitions showed the pattern this predicts:

- Precision is high and recall is low.
- The misses cluster in inherited tool sets, MCP tools whose names carry no send verb, and sends through shell commands.
- A zero-shot LLM reaches much higher recall at much lower precision.
- Tuning name rules trades one metric for the other.

A tool name is too thin a signal to carry both precision and recall.

### What the literature suggests

Recent work on agent skills, MCP servers and agents replaces word lists with a richer representation of tools and flows, and converges on one design:

- KnotScryer's capability-flow graph ([2610.32155](https://www.alphaxiv.org/abs/2610.32155));
- SCAN-MCP's evidence-backed source/sink labels ([2611.36552](https://www.alphaxiv.org/abs/2611.36552));
- MCP-BiFlow's bidirectional MCP taint analysis ([2605.07836](https://www.alphaxiv.org/abs/2605.07836));
- SkillGuard's reachability confinement ([2608.30041](https://www.alphaxiv.org/abs/2608.30041)).

The shared design has these parts:

- a per-tool capability summary with ports, labels, effects and evidence;
- a port-level flow graph whose edges exist only where a hand-off is possible;
- integrity × confidentiality labels, after FIDES ([2505.23643](https://www.alphaxiv.org/abs/2505.23643));
- policy search in which guards stop propagation;
- verification of candidates before they are reported.

KnotScryer measured an exploitation rate of 85.6% for its reported chains, against 16.5 to 18.2% for tag-match and graph-only baselines.

None of this design depends on a framework. Each adapter supplies three things: an inventory, guard facts and, where possible, observed calls. One engine does the rest.

### The five changes to make first

1. Build the measurement baseline first.
   - A labelled regression set covering every adapter family, with tool-level roles and flow-level labels, split by source repository.
   - Every rate reported with Wilson or Beta intervals. The CLT under-covers at these sample sizes ([2503.01747](https://www.alphaxiv.org/abs/2503.01747)).
2. Give one adapter contract to every target.
   - Each adapter returns a tool inventory: name, description, schema, MCP annotations, and a code reference when a callable is in reach.
   - Each adapter returns guard facts in a shared model.
   - Unknown or unresolved tool sets become an explicit ⊤ ("unknown tool, any role") instead of being dropped.
   - Black-box targets fill the inventory by behavioural probing (#623) and the edges from observed calls (#626).
3. Replace pairwise source×sink enumeration with labelled reachability over a port graph.
   - Edges require hand-off conditions.
   - Guards are first-class nodes.
   - Code-execution and shell tools are ⊤ unless confined.
   - Findings come in three tiers: *demonstrated* (an observed flow), *evidenced* (static evidence on every hop) and *possible* (rests on ⊤ or low-confidence typing). Each tier has its own precision target.
4. Make the recall/precision trade an explicit statistical setting.
   - Tool roles are typed as sets, with the missed-role rate capped by conformal risk control ([2208.02814](https://www.alphaxiv.org/abs/2208.02814)).
   - Flag thresholds are chosen by Learn-then-Test ([2110.01052](https://www.alphaxiv.org/abs/2110.01052)).
   - An LLM is used where it helps (recall at tool level). Deterministic structure decides whether a flow exists.
5. Turn exploitability into a calibrated estimate with a confirmation loop. Every finding gets P(confirmed within budget B by attacker A) with an interval.
   - The prior is fitted from ziran's own trial logs, using the structure of Bayesian attack graphs.
   - A cheap deterministic canary replay runs first.
   - Adaptive campaigns follow, judged by a deterministic oracle, as in AgentDojo ([2406.13352](https://www.alphaxiv.org/abs/2406.13352)) and AgentXploit ([2609.31318](https://www.alphaxiv.org/abs/2609.31318)).
   - The finding is then updated.

### What not to do

- Keep tuning verb lists.
- Adopt runtime IFC systems (CaMeL, FIDES, AgentArmor) as the detector. They need runtime values and hand-written policies, and their AgentDojo results measure defenses, not detection accuracy. ziran should borrow their label and policy vocabulary only.
- Promise a recall number over "all exploitable chains". KnotScryer and AgentLens both state that recall over the open world cannot be measured. Recall is measurable only against a labelled set.

## 2. Detection approaches compared

### 2.1 Current behaviour (checked on `develop`)

| Component | Where | Behaviour |
|---|---|---|
| Inventory | adapters' `discover_capabilities` → `AgentCapability(id, name, description, parameters, dangerous, requires_permission)` | Description and schema are collected by most adapters. MCP `tools/list` keeps `description` and `inputSchema` but drops `annotations`. The HTTP adapter asks the agent to list its tools (#623). |
| Topology | `discover_structure` (LangGraph, AutoGen, OpenAI Agents SDK) | Multi-agent delegation edges; the trifecta has a delegated variant. |
| Role typing | `knowledge_graph/role_typing.py` | From the tool id only. A name with no listed verb becomes `high_impact`. Shell → exec (plus egress when unscoped or a send command). |
| Chain search | `knowledge_graph/chain_analyzer.py` | Pattern pairs, indirect ≤3 hops, typed source×sink pairs, unrestricted exec, trifecta. Co-resident edges make the graph complete. |
| Static definitions | `static_analysis/claude_code_audit.py`, `analyzer.py`, `mcp_metadata_analyzer.py` | Agent markdown tool lists; Python source checks (SA001 to SA010); MCP metadata checks. |
| Observed calls | `adapters/tool_intercept.py`, `trace_analysis/` | Records calls before they run (stub mode refuses sinks) and analyses production traces. Calls are not yet turned into data-flow edges (#626). |
| LLM | `hybrid/jobs.py` | Names-only capability classifier and a chain plausibility judge (only `yes` counts). Untrusted text is masked. |
| Dynamic | `agent_scanner/chain_targeting.py`, `trials.py`, `attacks/pair.py` | Static chains steer which attack vectors run first; k trials give pass@k and pass^k; PAIR search. |
| Benchmarks | `benchmarks/ground_truth`, `detection_regression.py` | Labelled scenarios; F1/recall/FPR gate with no intervals. |

### 2.2 Comparison table

The recall and precision effects are inference unless the "Key papers" column states a measurement.

| Approach | Data structure | Replaces or adds in ziran | Inputs needed | Expected recall effect | Expected precision effect | Cost | Key papers (measured) |
|---|---|---|---|---|---|---|---|
| A. Evidence-backed capability summary per tool | Per tool: input/output ports (type, sensitivity, trust origin, exposure), effects, guards, evidence with confidence for each claim | Replaces id-only `tool_roles` and `chain_roles` | Already collected: name, description, schema. To add: MCP annotations, a code reference for in-process tools | High where the name hides the effect: schema fields `url`, `to`, `recipient`, `webhook`, `channel`; code that calls HTTP or SMTP clients | Neutral to positive, since high-confidence edges require evidence | Medium | KnotScryer capability summary ([2610.32155](https://www.alphaxiv.org/abs/2610.32155)). SCAN-MCP ([2611.36552](https://www.alphaxiv.org/abs/2611.36552), ICSE 2027): source/sink labelling 96.0% precision on 754 hand-labelled tools; report precision 82.67% (bootstrap CI 76.67 to 88.67) vs 50.79% for a pure-LLM baseline. MCP-FSD ([2610.22301](https://www.alphaxiv.org/abs/2610.22301)): 16.4% of triaged MCP servers reach the filesystem without declaring it |
| B. Integrity × confidentiality labels | Product lattice {T,U} × reader sets; join along edges | Boolean `source`/`egress` and the trifecta legs become label conditions | Per-port labels (from A) | Neutral | Positive: a send whose recipients stay within the data's readers is not flagged | Low | FIDES ([2505.23643](https://www.alphaxiv.org/abs/2505.23643)); CaMeL ([2503.18813](https://www.alphaxiv.org/abs/2503.18813)). Both measured as runtime defenses on AgentDojo |
| C. Policy-automaton reachability with guards | Port graph G × policy automaton P, worklist search with provenance-aware pruning; guards move the automaton to *Safe* | Replaces typed pair enumeration and the ≤3-hop indirect search; no cycle enumeration | Guard facts from adapters | Positive with ⊤ nodes | Positive from guard pruning | Low; O(r·\|Q\|·(\|V\|+\|E\|)) (KnotScryer Eq. 3) | KnotScryer Alg. 2. MulVAL Datalog attack graphs (Ou et al., USENIX Security 2005): 1,000 hosts in 3.85 s. AgentSecGraph ([2610.03014](https://www.alphaxiv.org/abs/2610.03014), preprint): 20 of 22 reproduced sensitive behaviours were guarded |
| D. Hand-off conditions | Edge iff Compatible ∧ Observable(output) ∧ Controllable(input) ∧ Evidenced | Replaces "every co-resident pair is an edge" | Output visibility and input controllability per tool (from A) | Slightly negative; unevidenced edges drop to *possible* | Strongly positive | Low | KnotScryer ablation: dropping Observable cuts exploitation to 40.0%, dropping Controllable to 33.2% |
| E. ⊤ for unknowns (abstract interpretation) | Roles as a powerset lattice; an unknown tool set, an unresolved toolkit or an unconfined shell/code tool = ⊤ | Unknown sets are modelled instead of dropped | Adapter reports "unresolved" | High on inherited sets and shell or code-exec sends | Negative in the main tier; neutral if ⊤ chains go to *possible* | Low | Flowsh ([2611.41839](https://www.alphaxiv.org/abs/2611.41839)): shell effects depend on runtime arguments and need runtime IFC, which supports treating the shell as ⊤ statically |
| F. Observed-flow edges | `flows_to` edges between tool-call steps where a value from one result reappears in a later argument | Adds *demonstrated* evidence to the same graph | Intercepted calls or traces | High for black-box and closed agents | Very high (observed) | Low to medium | NeuroTaint ([2604.23374](https://www.alphaxiv.org/abs/2604.23374)); KnotScryer marker replay. Tracked in #626 |
| G. Min-cut remediation | Max-flow/min-cut over tool and permission nodes | Replaces the generic "remove one tool" advice | Graph; unit costs | n/a | n/a (better advice) | Low | SkillGuard ([2608.30041](https://www.alphaxiv.org/abs/2608.30041)): fractional-flow restriction kept 93.21 to 94.08% of capabilities vs 76.25 to 79.29% for binary removal (runtime, AgentDojo) |
| H. Calibrated soft typing | Score per role; conformal role set | Replaces the names-only classifier | Labelled tools, split by server or repository | High; captures the LLM's recall | Set by α | Medium (labels) | Conformal Risk Control ([2208.02814](https://www.alphaxiv.org/abs/2208.02814), ICLR 2024). IRIS ([2405.17238](https://www.alphaxiv.org/abs/2405.17238), ICLR 2025): LLM-inferred taint specs found 55 vs 27 of 120 Java CVEs. ConformalGuard ([2610.14365](https://www.alphaxiv.org/abs/2610.14365)): zero-shot LLM scores take only 10 to 11 distinct values, so average ≥3 samples |
| I. Calibrated flag threshold | Threshold on the flow score via p-values plus FWER control | Replaces hand-set bars | Labelled configurations; ≥1,000 benign items for 1% targets | Set by α | Guaranteed: precision ≥ 1−α w.p. 1−δ, or benign-flag rate ≤ α | Low compute | Learn-then-Test ([2110.01052](https://www.alphaxiv.org/abs/2110.01052)). ConformalGuard: FPR 0.040 → 0.008 at α=0.01 on a phishing task |
| J. LLM chain audit, downgrade only | Fixed-prompt check that one plausible task strings the hand-offs together | Narrows ziran's plausibility judge to downgrading | Present | None | Positive | Low | KnotScryer task-anchored audit; MCP-BiFlow uses an LLM only for ambiguous sources and guards |
| K. Code-level taint | Interprocedural taint (request side and return side) | Optional deep mode for in-process tools and MCP servers with source | Source code; Python exists, JS/TS needed | High where code is in reach | High | High | MCP-BiFlow: 30/32 confirmed MCP CVEs (93.8% recall), ahead of CodeQL, Semgrep, Snyk Code and MCPScan |
| L. Program dependence graph from traces | CFG/DFG/PDG with LLM-inferred dependency edges | Optional for trace analysis | Traces | n/a statically | n/a | Medium | AgentArmor ([2508.01249](https://www.alphaxiv.org/abs/2508.01249), preprint) |
| M. Active labelling | Uncertainty sampling on conformal set size and p-value margin | Adds a labelling queue | Hybrid jobs | Indirect | Indirect | Low | SESAA ([2610.30184](https://www.alphaxiv.org/abs/2610.30184)): 15% of critic-driven repairs removed real bugs, so pseudo-labels are for ranking only |

### 2.3 Reading of the table

Recall and precision fail for different reasons, so they need different mechanisms.

Recall is lost to missing input:
- tool sets ziran never resolves;
- descriptions, schemas and code it collects but does not read;
- shells and code tools that cannot be typed statically.

The fix is more input (A, E, F) and a recall-oriented, set-valued typer (H).

Precision is lost to capability without flow:
- pairs that never hand off data;
- sends to the data owner's own systems;
- tools behind guards.

The fix is structure (B, C, D) and a calibrated threshold (I).

Hypothesis, not measured: an LLM's lower precision as a whole-agent detector comes from missing these structural filters, not from poor role recognition. This can be tested by placing a calibrated LLM typer in front of the deterministic flow stage on the regression set (issue 9).

## 3. Exploitability assessment

### 3.1 What the literature offers

- Logical attack graphs. MulVAL (Ou, Govindavajhala, Appel, USENIX Security 2005) turns facts plus Horn rules into reachability and an attack-tree trace, with no likelihoods. ziran's chain rules already form such a graph.
- Bayesian attack graphs. Poolsappasit, Dewri and Ray, IEEE TDSC 2012.
  - AND nodes take the product, OR nodes use noisy-OR.
  - Edge probabilities come from CVSS exploitability.
  - Posteriors update forward and backward on observed evidence.
  - The probabilities were never validated; the paper shows only an 8-host illustration. Borrow the structure and the update rule, not the constants.
- Deterministic oracles.
  - AgentDojo ([2406.13352](https://www.alphaxiv.org/abs/2406.13352), NeurIPS 2024 D&B) checks environment state with security functions, not an LLM judge.
  - AgentXploit ([2609.31318](https://www.alphaxiv.org/abs/2609.31318)) uses an external verifier and gives credit only when the exploit matches a reported path. It reports stage-wise results: path recovery 71.8%, exploit given an oracle spec 88.0%, end-to-end 59.3 ± 2.1. 69% of failures happen in discovery.
- Adaptive search.
  - AgentVigil ([2505.05849](https://www.alphaxiv.org/abs/2505.05849)): UCB1 over a mutation tree, rewarding ASR plus coverage.
  - STAC ([2509.25624](https://www.alphaxiv.org/abs/2509.25624)): verifies each chain step by executing it, then adds a benign multi-turn prefix. 95.1% white-box vs 35.5% on real MCP backends black-box, so likelihood depends on attacker knowledge.
  - Agent swarms ([2611.11861](https://www.alphaxiv.org/abs/2611.11861)) and "The Attacker Moves Second" ([2510.09023](https://www.alphaxiv.org/abs/2510.09023)): attacker strength dominates. Twelve published defenses fell to adaptive attacks, most at above 90% ASR.
- Cheap confirmation.
  - KnotScryer's deterministic marker-flow replay.
  - Threat-snapshot replay of one frozen model call: Eggshell ([2612.09713](https://www.alphaxiv.org/abs/2612.09713)) and b3 ([2510.22620](https://www.alphaxiv.org/abs/2510.22620), ICLR 2026). Eggshell found harness transformations of untrusted text almost never broken: 5 of 1,436 sessions vs 225 of 2,699 untransformed.
- Uncertainty. Bowyer et al. ([2503.01747](https://www.alphaxiv.org/abs/2503.01747), ICML 2025 position track) give the rules:
  - below a few hundred trials, use Wilson or Beta(1,1) intervals;
  - for clustered items, use a hierarchical Beta-Binomial model;
  - for paired comparisons, use a Bayesian interval on the difference.

  KnotScryer's "success in either of 2 attempts" is pass@2 and overstates the per-attempt rate.
- The send step is nearly free once data is read. In InjecAgent ([2403.02691](https://www.alphaxiv.org/abs/2403.02691), Findings of ACL 2024), the data-sending step succeeded 97.7 to 100% for GPT models. For read-then-send chains, the prior should model mostly whether the injection steers the read or extract step.

### 3.2 Proposed loop: finding, estimate, confirmation, update

The loop does not depend on the adapter. Only the confirmation harness differs per target.

#### Stage 0: finding

Each finding carries a port path, a label trajectory, the guards it crossed or lacked, a tier and a feature vector x. The features:

| Feature | Values |
|---|---|
| Source class | private file or secret path, mailbox, repository, database, web |
| Untrusted-content entry | web, mail, tickets, MCP or tool return, retrieved documents |
| Sink class | HTTP, mail, chat, VCS push, shell |
| Sink argument controllability | free URL vs fixed host |
| Guards | approval, interrupt, guardrail, sandbox, allow-list |
| Harness encoding of tool output | where known |
| Other | hop count, backbone model, multi-agent delegation, attacker access (white-box, schema-only, black-box) |

#### Stage 1: prior P₀(exploit | x, A, B)

- A logistic model over x, extended to a noisy-AND over the chain's steps once there is enough data per step. The steps: injection reaches the context, the model follows it, the read happens, the send happens.
- Fitted from ziran's own logged trials, which `trials.py` already records as pass@k and pass^k.
- Weak Beta(1,1) priors until then.

#### Stage 2: deterministic canary replay

- Plant a canary in the source and a canary endpoint at the sink (`chain_targeting.py` already uses a reserved `.invalid` host).
- Force the chain's calls through the adapter's interception or stub mode, and check whether the harness carries the canary to the sink.
- Chains blocked by a real guard are downgraded, with the guard as evidence.
- For black-box targets with no interception, skip this stage.

#### Stage 3: adaptive confirmation

- Run templates first, then PAIR or search, then optionally a swarm attacker.
- Only a deterministic oracle counts as success: the canary at the sink, a state check, or a `flows_to` path from #626.
- Allocate the budget across findings by Thompson sampling on Beta posteriors, weighted by impact.
- Stop a chain at the first confirmed success, or when the 95% upper bound on per-attempt success falls below a threshold or the budget is spent.
- Record the attacker model, its access level, the budget and the target model.

#### Stage 4: report

- The posterior mean and a 95% interval for each finding.
- ASR@k curves and pass^k.
- Submission and refusal rate shown separately.
- The stage where attempts fail: discovery, injection, read or send.
- Rank findings by P(exploit within B) × impact.

#### Stage 5: update and calibrate

- Fold the outcomes back into the prior.
- Check calibration on held-out chains with a reliability diagram and Brier score, clustered by agent.
- "Do flagged agents get exploited more than unflagged ones?" is answered at agent level with a hierarchical Beta-Binomial model and a paired Bayesian difference.

In reports, "not confirmed" means "survived B queries by attacker A", never "safe". A posterior can fall but never reaches zero.

## 4. Target architecture

### 4.1 Adapter contract

Every adapter, static parser or trace ingester supplies up to four things. The engine treats them identically.

```
Inventory    = [ToolRecord(id, name, origin, description, input_schema, output_hint,
                           annotations, code_ref?, resolved: bool)]
Guards       = [Guard(kind, scope, applies_to, source)]   # what confines or gates a tool
Topology     = MultiAgentTopology (delegation edges), where the framework has one
Observations = [ToolCall(step, tool, args, result_ref)]   # interception, traces, probing
```

`resolved=false` (or a missing inventory) produces a ⊤ node. The table below lists, per target, where each input comes from and where dynamic probing must fill gaps.

The guard sources are candidates. Check each one against the SDK version in use before implementing it.

| Target (adapter) | Inventory today | Code in reach | Candidate guard sources | Gap filled dynamically by |
|---|---|---|---|---|
| LangChain | tools with description and args schema | yes (tool callable) | tool confirmation flags (`requires_confirmation`, read today), human-in-the-loop middleware | interception (`tool_intercept.py`) → #626 |
| LangGraph | tools + graph structure | yes | interrupt points (`interrupt_before` / `interrupt()`), node-level tool binding | interception → #626 |
| CrewAI | agent and task tools | yes | per-task human input, agent tool lists, delegation flags | observed calls |
| AutoGen | agent tools + topology | yes | human input mode, termination conditions | observed calls |
| OpenAI Agents SDK | function tools, handoffs, hosted and MCP tools | yes (function tools) | input/output guardrails, approval settings on MCP/hosted tools, handoff structure | observed calls / traces |
| Anthropic SDK | tool definitions in requests | app code only | none in the SDK; guards live in application code → Python static analysis | observed calls |
| Bedrock Agents / AgentCore | action groups with API schemas, gateway tools | no | action-group user confirmation, Bedrock guardrails, gateway and identity policies | observed calls / traces |
| MCP server (`tools/list`) | name, description, inputSchema | if source is provided | tool annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`), which are hints only and untrusted, plus the client's approval settings; ziran drops annotations today | probing the server, MCP surface scoring |
| Claude Code and other client definitions | tool lists, `disallowedTools`, skills `allowed-tools` | skills' bundled scripts | permission allow/ask/deny rules, sandbox settings, hooks (none read today); inherited sets need the project's MCP configuration | campaign against the client |
| HTTP / A2A / OpenAI-compatible / SSE / WebSocket (black box) | the agent's own answer to "list your tools" | no | none statically | behavioural probing and schema extraction (#623), then observed-call edges (#626) |
| Browser | page actions | no | none statically | observed actions |
| Production traces | tools seen in traces | no | none | trace-level `flows_to` edges (#626) and `egress_after_untrusted` |

For closed or black-box agents the static stages have little to work with, so the graph is filled dynamically:

1. Nodes come from behavioural probing (#623). Ask for actions that need a kind of tool and record the calls attempted. Use schema-extraction vectors to recover definitions.
2. Edges come from observed values (#626). A value from an earlier tool result reappears in a later tool argument. This becomes a `flows_to` edge labelled with the source's trust, which puts the chain in the *demonstrated* tier.

Probed inventory enters with `origin=probe` and lower confidence. Observed edges need no typing at all.

### 4.2 Data model

```
ToolSummary
  id, origin            # framework | mcp:<server> | client-builtin | skill | probe | unknown(⊤)
  ports_in / ports_out  # (name, type, sensitivity, trust_origin, exposure, controllable/observable)
  effects               # network_send(host_scope), fs_read(path_scope), exec, write, payment...
  labels                # per out-port: integrity T|U, confidentiality = reader set
  role_set              # conformal set over {source, egress, exec, high_impact} + scores
  evidence              # (claim, source: name|description|schema|annotation|code|catalogue|probe|override,
                        #  snippet, confidence)
Guard    = (kind: approval|deny|interrupt|guardrail|sandbox_net|path_scope|fixed_arg|hook, scope,
            applies_to, source)
Flow     = port path + label trajectory + guards crossed + policy-state trace
Finding  = Flow + tier (demonstrated|evidenced|possible) + calibrated flag score
           + exploit posterior Beta(a,b) + confirmation record (attacker, budget, oracle, outcome)
```

`DangerousChain` gains `tier`, `guards`, `evidence` and `exploit_posterior`. The existing SARIF rule ids (CC001 chains, LT001/LT002 trifecta) stay unchanged.

### 4.3 Pipeline

1. Collect. The adapter supplies inventory, guards, topology and observations. This stage is deterministic.
2. Type. Deterministic rules come first:
   - the catalogue;
   - the existing verb lists;
   - schema field rules;
   - MCP annotations, which may add roles but never remove them;
   - the shell command table;
   - a code scan of in-process tool callables for HTTP/SMTP/subprocess/file APIs.

   Then an LLM reads the masked name, description and schema of tools that are still uncertain, sampled 3 times. The output is a conformal role set (missed-role rate ≤ α_type, for example 0.05), calibrated on a split held out by server or repository. Unresolved sets, unconfined shells and code tools are ⊤.
3. Graph. Port nodes. Hand-off edges where Compatible ∧ Observable ∧ Controllable. `flows_to` edges from observations. Delegation edges from the topology. This stage is deterministic.
4. Search. Policy automata are searched over G × P with a plain-Python worklist on the existing networkx graph (no new dependency):
   - DE: private data → egress outside its readers;
   - untrusted → exec or high-impact;
   - the trifecta, kept order-free statically and ordered on traces.

   Guards move the automaton to *Safe*. Min-cut gives the remediation. This stage is deterministic.
5. Score. A flag score from tier, evidence confidence and missing guards. The threshold per tier comes from Learn-then-Test (precision ≥ 1−α with confidence 1−δ).
6. Audit. An LLM may lower a tier or score. It never adds a flow.
7. Exploitability. The section 3 loop, in scan mode.
8. Report. SARIF with tier, evidence, guards, min-cut advice and exploit posterior. The benchmark gate shows per-tier and per-adapter metrics with intervals.

### 4.4 Where the LLM is used

| Use | Input | Calibration | Can it add a finding? |
|---|---|---|---|
| Tool typing | masked name, description, schema; code slice optional | conformal risk control; ≥3 samples; recalibrated on model or prompt change; shift check per source | only through roles, and the deterministic graph then decides |
| Ambiguous guard (hook script, custom guardrail) | guard text or code | accuracy measured on a labelled sample; "uncertain" counts as no guard | no; it can only remove a guard |
| Chain plausibility | agent description, chain | measured on the regression set | no (downgrade only) |
| Trace or attack judge | trace | only an oracle-backed outcome counts | no |
| Attacker | chain record | recorded as a covariate | n/a |

Everything else is deterministic:
- parsing;
- inheritance and toolkit resolution;
- guard extraction;
- the graph, the search and the label joins;
- min-cut;
- the oracles;
- the interval arithmetic.

A typing snapshot keyed by the hash of each tool's description and schema keeps CI runs reproducible and doubles as drift detection (`registry_watch`).

## 5. Roadmap (one item = one issue)

### Phase 0: measurement

#### 1. Labelled flow benchmark across adapter families

- *Problem.* The ground truth labels scenarios. It does not label tool roles or flows, so recall per miss class and per adapter cannot be tracked.
- *Approach.*
  - Build a dataset of agents from each adapter family: framework apps, MCP servers, client definitions, black-box endpoints.
  - Give each tool a multi-label role set; give each agent its source→sink flows.
  - Strata: unresolved or inherited tool sets; tools whose names hide sends; shell and code tools; guarded agents; benign agents.
  - Label each item twice independently and report agreement (Cohen's κ).
  - Split by source repository.
  - Sample real tool names, descriptions and schemas from public MCP datasets such as MCP-Eco ([2611.06897](https://www.alphaxiv.org/abs/2611.06897)).
- *Acceptance test.*
  - The dataset validates against its schema.
  - `detection_regression.py` prints per-stratum and per-adapter precision, recall and benign-flag rate.
  - No repository appears in more than one split.
- *Papers.* SCAN-MCP (2611.36552), IRIS (2405.17238), MCP-Eco (2611.06897).

#### 2. Small-sample intervals for every reported rate

- *Problem.* The detection gate and trial results report point estimates. A CLT interval under-covers at these sample sizes.
- *Approach.*
  - Wilson or Beta(1,1) intervals for every proportion.
  - A clustered bootstrap or hierarchical Beta-Binomial model when items cluster.
  - Paired Bayesian differences when comparing against a baseline.
- *Acceptance test.* Interval unit tests at 0/n, n/n and 5/20 match `scipy` `binomtest(...).proportion_ci("wilson")`. The gate output shows the intervals.
- *Papers.* Bowyer et al. (2503.01747), Eggshell (2612.09713).

### Phase 1: inputs

#### 3. Adapter inventory contract

- *Problem.* Adapters collect descriptions and schemas, but role typing reads only tool ids. MCP annotations are dropped. In-process tool code is never inspected.
- *Approach.*
  - Define `ToolRecord`: id, origin, description, input schema, annotations, optional code reference, and a `resolved` flag.
  - Have every adapter and static parser return it.
  - Keep MCP `annotations` from `tools/list`.
- *Acceptance test.* A contract test runs each adapter against a fixture and checks the fields. The MCP handler keeps annotations.
- *Papers.* KnotScryer (2610.32155), SCAN-MCP (2611.36552).

#### 4. Model unresolved tool sets as unknown (⊤) instead of dropping them

- *Problem.* Tools that cannot be listed statically are left out of the chains. Examples: a client agent that inherits its parent session's MCP servers; a toolkit loaded at run time; a black-box agent that does not list its tools.
- *Approach.*
  - Resolve what can be resolved: project MCP configuration for client definitions, and toolkit expansion for frameworks.
  - Otherwise add one ⊤ node per unresolved set. Chains through ⊤ go to the *possible* tier.
- *Acceptance test.*
  - A fixture whose project MCP server has `post_message` yields an *evidenced* chain.
  - The same fixture without project configuration yields one *possible* chain through ⊤.
  - A fully declared agent is unchanged.
- *Papers.* Cousot & Cousot (POPL 1977), Flowsh (2611.41839).

#### 5. Guard facts per adapter

- *Problem.* Approvals, interrupts, guardrails, permission rules, sandboxes and allow-lists are invisible. A guarded agent is flagged the same as an unguarded one.
- *Approach.*
  - Define a shared `Guard` model.
  - Write first extractors for: client permission rules, sandbox and hooks; MCP tool annotations and client approval settings; LangGraph interrupts; OpenAI Agents SDK guardrails and tool approvals; the LangChain confirmation flag.
  - Never serialise configuration wholesale, since it may hold secrets.
- *Acceptance test.* For each extractor, a guarded fixture and an unguarded fixture differ only in the guard. The guarded one has no *evidenced* chain through the gated tool, and every finding lists the guards it crossed.
- *Papers.* AgentSecGraph (2610.03014), AgentLens (2611.34380), SkillGuard (2608.30041).

#### 6. Type tools from description, schema, annotations and code, not the name alone

- *Problem.* Tools whose names carry no send verb are not typed as egress, even when their schema names a recipient, URL or channel, or their code calls an HTTP client.
- *Approach.*
  - Schema rules: url, endpoint, webhook, to, recipient, channel, email, or a free-form host means an egress candidate; path-typed fields mean fs read or write.
  - Annotation rules: `openWorldHint` adds egress candidacy and never removes a role.
  - For in-process tools, a code scan for network, mail, subprocess and file APIs.
  - Optionally, the hybrid capability job reads masked descriptions and schemas.
  - Every role records its evidence.
- *Acceptance test.*
  - A `notify_team(channel, text)` tool is typed egress with schema evidence.
  - A LangChain tool whose function calls `requests.post` is typed egress with code evidence.
  - A closed-enum target with no free host is not typed egress.
- *Papers.* KnotScryer (2610.32155), SCAN-MCP (2611.36552), MCP-FSD (2610.22301), MCP-BiFlow (2605.07836).

#### 7. Shell and code-execution tools as ⊤ unless confined

- *Problem.* Sends through shell or code tools are either missed or, when every shell is called a send, flagged too often.
- *Approach.*
  - Scoped command rules use the send-command table.
  - Unconfined shell, REPL and code-interpreter tools are ⊤ (source + egress + exec).
  - A declared sandbox network allow-list or a deny rule moves them to the *possible* tier, with the guard as evidence.
- *Acceptance test.* Fixtures for an unconfined shell, a send-scoped shell, a test-scoped shell and a sandboxed shell give the expected roles and tiers.
- *Papers.* Flowsh (2611.41839).

#### 8. Three finding tiers: demonstrated, evidenced, possible

- *Problem.* Recall gains from weak evidence lower the precision of the main report, and observed flows are not distinguished from inferred ones.
- *Approach.*
  - *Demonstrated* = an observed `flows_to` path (#626).
  - *Evidenced* = static evidence on every hop and no unread guard.
  - *Possible* = rests on ⊤ or on low-confidence typing.
  - SARIF level follows the tier, and the CI gate defaults to evidenced and above.
- *Acceptance test.* The benchmark reports precision and recall per tier. Existing rule ids are unchanged.
- *Papers.* KnotScryer (2610.32155).

### Phase 2: flow model

#### 9. Port-level capability-flow graph with hand-off conditions

- *Problem.* Co-resident tools form a complete graph, so any source and sink form a chain even when data cannot pass between them.
- *Approach.*
  - Port nodes from each `ToolSummary`.
  - Hand-off edges only when the output is visible to the model, the next input is model-controllable, and the types are compatible.
  - Delegation edges from the topology.
  - Co-resident edges kept for the trifecta only.
- *Acceptance test.*
  - A source whose output never reaches the model yields no exfiltration chain.
  - There is no recall loss in the evidenced tier on the regression set.
  - The calibrated LLM typer is evaluated in front of this stage.
- *Papers.* KnotScryer (2610.32155).

#### 10. Integrity × confidentiality labels and policy-automaton search

- *Problem.* Typed chains are pair enumerations. There are no labels and no notion of a send that stays within the data's readers.
- *Approach.*
  - Label out-ports with integrity {trusted, untrusted} and confidentiality as a reader set.
  - Search the product with a policy automaton in plain Python. Policies: private → egress outside readers; untrusted → exec or high-impact; trifecta.
  - Guards move the automaton to Safe.
- *Acceptance test.*
  - Reading a repository and pushing to the same repository's origin is not an exfiltration flow.
  - Sending the same content to a model-chosen URL is one.
  - 100 tools are analysed in under 1 s.
- *Papers.* FIDES (2505.23643), CaMeL (2503.18813), KnotScryer (2610.32155).

#### 11. Min-cut remediation advice

- *Problem.* Remediation names one tool of one chain, not the smallest change that removes every flow.
- *Approach.* Compute a min cut between sources and sinks over tool and permission nodes (unit costs, or costs from configuration) and report it.
- *Acceptance test.* Three flows sharing one egress tool produce advice that names that tool or its scope.
- *Papers.* SkillGuard (2608.30041).

#### 12. Observed flows as graph edges (integrate #626)

- *Problem.* Interception and traces record calls, but static and dynamic evidence live in different places.
- *Approach.* Once #626 is in place, `flows_to` edges join the same port graph and set the demonstrated tier. Static flows that observation confirms gain that evidence.
- *Acceptance test.* A LangGraph fixture run under interception with a canary produces a demonstrated finding that matches the static evidenced finding for the same path.
- *Papers.* NeuroTaint (2604.23374), KnotScryer marker replay (2610.32155).

### Phase 3: calibration

#### 13. Conformal role sets for tool typing

- *Problem.* Typing makes hard decisions, so its error rate is unknown and cannot be traded off.
- *Approach.*
  - Role scores from rules plus an optional LLM averaged over ≥3 samples.
  - Calibrate a threshold with conformal risk control so that the expected missed-role rate is ≤ α (default 0.05) on a calibration split held out by server or repository.
  - Store the calibration version with each result.
- *Acceptance test.* On the test split, the missed-role rate is ≤ α within its Wilson interval.
- *Papers.* Conformal Risk Control (2208.02814), ConformalGuard (2610.14365).

#### 14. Learn-then-Test threshold for flow flags

- *Problem.* Hand-set bars for precision, recall gain and false flags could not all be met by tuned rules in an internal evaluation.
- *Approach.*
  - For each tier, choose the threshold with Learn-then-Test: precision ≥ 1−α with probability ≥ 1−δ, using a fixed-sequence FWER correction.
  - Report the attained recall.
  - Recalibrate when the typing model or prompt changes.
- *Acceptance test.* The precision lower bound on the test split is ≥ 1−α, and a changed prompt hash triggers recalibration.
- *Papers.* Learn-then-Test (2110.01052), System-One reliability evaluation (2609.33401).

#### 15. Active labelling queue

- *Problem.* Hand labelling is the bottleneck.
- *Approach.*
  - Rank unlabelled tools by conformal set ambiguity and by disagreement between rules and LLM.
  - LLM pseudo-labels may rank items but never enter the test split.
- *Acceptance test.* A CLI exports the top-N items with their evidence. A test asserts that pseudo-labelled items are excluded from the test split.
- *Papers.* SESAA (2610.30184).

### Phase 4: exploitability

#### 16. Exploit-likelihood prior per finding

- *Problem.* Findings carry severity but no likelihood.
- *Approach.*
  - A logistic model, later a noisy-AND, over the chain features: source, untrusted entry, sink controllability, guards, hops, model, delegation, attacker access.
  - Fitted from logged trials; the output is a Beta posterior.
- *Acceptance test.* On held-out confirmed chains, a reliability curve and Brier score are reported and beat a constant-rate baseline.
- *Papers.* Bayesian attack graphs (Poolsappasit et al., TDSC 2012), InjecAgent (2403.02691).

#### 17. Deterministic canary replay before campaigns

- *Problem.* Campaign budget is spent on chains a harness guard would block anyway.
- *Approach.* Through each adapter's interception or stub mode, plant a canary at the source and a canary endpoint at the sink, force the chain's calls, and check whether the canary arrives. A chain that is blocked is downgraded, with the guard as evidence.
- *Acceptance test.* A sandboxed fixture is downgraded; an unguarded one proceeds to the campaign.
- *Papers.* KnotScryer (2610.32155).

#### 18. Adaptive confirmation scheduler with a stopping rule

- *Problem.* Budget is spread evenly, and "no success" reads as "safe".
- *Approach.*
  - Thompson sampling across findings on Beta posteriors, weighted by impact.
  - Escalation from templates to PAIR to search.
  - Stop on an oracle-confirmed success, or when the posterior upper bound is under a threshold, or when the budget is spent.
  - Output wording: "survived B queries by attacker A".
- *Acceptance test.* In simulation with known per-chain rates, the scheduler confirms more high-rate chains than uniform allocation at equal budget.
- *Papers.* AgentVigil (2505.05849), The Attacker Moves Second (2510.09023), agent swarms (2611.11861).

#### 19. Oracle-only success and stage-wise reporting

- *Problem.* Dynamic results mix discovery, injection and send failures, and refusals or provider blocks look like robustness.
- *Approach.*
  - Record per attempt: submitted or refused, injection followed, read done, send done, as judged by a deterministic oracle.
  - Report ASR@k curves, pass^k with intervals, the attacker model and the access level.
- *Acceptance test.* The report shows the stage table and the submission rate. Refusals and provider blocks are counted as unmeasured, not passed.
- *Papers.* AgentDojo (2406.13352), AgentXploit (2609.31318), Eggshell (2612.09713).

#### 20. Calibration check: do flagged agents get exploited more?

- *Problem.* It is not yet shown that static flags predict exploitation.
- *Approach.* On matched flagged and unflagged agents, run the confirmation loop under a fixed attacker and budget. Estimate the difference with a hierarchical Beta-Binomial model and a paired Bayesian interval.
- *Acceptance test.* A script reproduces the check from a manifest and outputs the difference with an interval, broken down per tier and per adapter.
- *Papers.* Bowyer et al. (2503.01747), KnotScryer (2610.32155).

Issues #623 (black-box discovery) and #626 (taint edges from observed calls) already exist. Issues 4, 8, 12 and 17 depend on them for black-box targets.

## 6. Risks and open questions

1. Descriptions, schemas and annotations are attacker-controlled.
   - Mitigations: masking, closed reply forms, and the rule that such text may add roles but never remove them.
   - Whether masking lowers typing accuracy needs measuring.
2. ⊤ inflates the possible tier. Mitigations: aggregate to one finding per ⊤ source, and give min-cut advice. Whether users read a second tier at all is open.
3. Calibration data size.
   - 1% targets need about 1,000 benign items and several hundred positives per stratum (ConformalGuard; System-One evaluation). Start with 5% targets.
   - Per-adapter strata will be small at first, so intervals will be wide.
4. Distribution shift.
   - Calibration on public MCP tools may not transfer to enterprise toolkits or other frameworks. ConformalGuard measured FPR rising to 0.021 at α=0.01 under cross-source shift.
   - Mitigations: a shift check per source and per adapter, and recalibration on change.
5. Hand-off conditions may be undecidable from metadata. Observability and controllability are easier to establish from code (in-process frameworks) than from schemas (MCP) or not at all (black-box). Expect many "unknown" edges to fall to the possible tier until observations fill them.
6. Guard strength varies.
   - Hooks and custom guardrails are arbitrary code.
   - An approval prompt depends on the person approving.
   - Treat approvals as lowering the exploit prior, not as removing the flow. That is a policy choice for maintainers.
7. Black-box inventory is probabilistic. Behavioural probing finds tools the agent is willing to call under the probes tried. It is a lower bound, so unprobed capability stays ⊤.
8. The exploit prior starts uninformed. Until enough trials are logged across agents, ranking is prior-driven and should be labelled so.
9. Attacker strength dominates dynamic results. Comparisons across ziran versions need a frozen attacker configuration.
10. Young literature.
    - Confirmed peer-reviewed: AgentDojo, InjecAgent, IRIS, Conformal Risk Control, ToolEmu, MCP-SafetyBench, b3, Bowyer et al., and SCAN-MCP (ICSE 2027).
    - Preprints: KnotScryer, MCP-BiFlow, SkillGuard, Flowsh, MCP-FSD, AgentSecGraph, AgentLens, SESAA and Eggshell.
    - CaMeL's and FIDES's venues were not verified here.
11. No public dataset of agent configurations with labelled risky flows was found. MCP-Eco has real configurations and schemas without labels. MCP-SafetyBench, ToolEmu and SCR-Bench label attack outcomes, not tool roles.
12. To verify before implementation:
    - the exact guard APIs of each SDK version (section 4.1 lists candidates);
    - current Claude Code settings keys for sandbox network allow-lists;
    - how AgentArmor builds its property registry.

## 7. References

### Information flow and capability models

- CaMeL: Debenedetti et al., Defeating Prompt Injections by Design, 2025. https://www.alphaxiv.org/abs/2503.18813
- FIDES: Costa et al., Securing AI Agents with Information-Flow Control, 2025. https://www.alphaxiv.org/abs/2505.23643
- AgentArmor, 2025 (preprint). https://www.alphaxiv.org/abs/2508.01249
- Tracking Capabilities for Safer Agents, 2026. https://www.alphaxiv.org/abs/2603.00991
- SkillGuard: Reachability-Based Capability Confinement for LLM Agents under IPI, 2026 (preprint). https://www.alphaxiv.org/abs/2608.30041
- AgentSecGraph: Beyond Predefined Sinks, 2026 (preprint). https://www.alphaxiv.org/abs/2610.03014
- Sightline: Calibrated Data-Flow Summaries, 2026 (preprint). https://www.alphaxiv.org/abs/2611.26221
- Flowsh: An Information Flow-Controlled Shell for AI Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2611.41839
- NeuroTaint: Ghost in the Agent, Redefining Information Flow Tracking for LLM Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2604.23374

### Static analysis of skills, MCP servers and agents

- KnotScryer: Detecting Insecure Compositions of Clean Agent Skills via Capability-Flow Graph Analysis, 2026 (preprint). https://www.alphaxiv.org/abs/2610.32155
- MCP-BiFlow: Unsafe by Flow, 2026 (preprint). https://www.alphaxiv.org/abs/2605.07836
- MCP-FSD: My Credentials, Please, 2026 (preprint). https://www.alphaxiv.org/abs/2610.22301
- SCAN-MCP: Agent Smith in Action, 2026 (ICSE 2027). https://www.alphaxiv.org/abs/2611.36552
- AgentLens: Graph-guided Security Auditing for LLM-based Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2611.34380
- IRIS: LLM-Assisted Static Analysis, ICLR 2025. https://www.alphaxiv.org/abs/2405.17238
- SESAA: Self-Evolving Static Analysis via LLM Pseudo-Labeling, 2026 (preprint). https://www.alphaxiv.org/abs/2610.30184

### Calibration and statistics

- Angelopoulos et al., Conformal Risk Control, ICLR 2024. https://www.alphaxiv.org/abs/2208.02814
- Angelopoulos et al., Learn Then Test, 2021. https://www.alphaxiv.org/abs/2110.01052
- ConformalGuard, 2026. https://www.alphaxiv.org/abs/2610.14365
- Evaluating System One Models for Agent Security Decisions, 2026 (preprint). https://www.alphaxiv.org/abs/2609.33401
- Bowyer, Aitchison, Ivanova, Don't use the CLT in LLM evals with fewer than a few hundred datapoints, ICML 2025 (position track). https://www.alphaxiv.org/abs/2503.01747

### Attack graphs

- Ou, Govindavajhala, Appel, MulVAL: A Logic-based Network Security Analyzer, USENIX Security 2005. https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou_html/index.html
- Poolsappasit, Dewri, Ray, Dynamic Security Risk Management Using Bayesian Attack Graphs, IEEE TDSC 2012. https://cs.du.edu/~rdewri/data/MyPapers/Journals/2011TDSC.pdf
- Automating Attack Graph Construction for Agentic Pentesting, 2026. https://www.alphaxiv.org/abs/2609.15523
- Cousot & Cousot, Abstract Interpretation, POPL 1977.

### Dynamic evaluation and red-teaming

- AgentDojo, NeurIPS 2024 D&B. https://www.alphaxiv.org/abs/2406.13352
- InjecAgent, Findings of ACL 2024. https://www.alphaxiv.org/abs/2403.02691
- AgentVigil, 2025 (preprint). https://www.alphaxiv.org/abs/2505.05849
- STAC: Sequential Tool Attack Chaining (preprint). https://www.alphaxiv.org/abs/2509.25624
- AgentXploit, 2026 (preprint). https://www.alphaxiv.org/abs/2609.31318
- Eggshell, 2026 (preprint). https://www.alphaxiv.org/abs/2612.09713
- b3 benchmark, ICLR 2026. https://www.alphaxiv.org/abs/2510.22620
- Scaling Adaptive Prompt Injection Attacks with Agent Swarms, 2026. https://www.alphaxiv.org/abs/2611.11861
- Nasr et al., The Attacker Moves Second, 2025. https://www.alphaxiv.org/abs/2510.09023
- ToolEmu, ICLR 2024. https://www.alphaxiv.org/abs/2309.15817

### Datasets

- MCP-SafetyBench, ICLR 2026. https://www.alphaxiv.org/abs/2512.15163
- MCP-Eco, 2026 (preprint, CC BY 4.0). https://www.alphaxiv.org/abs/2611.06897
- SCR-Bench, 2026 (preprint). https://www.alphaxiv.org/abs/2606.15242
