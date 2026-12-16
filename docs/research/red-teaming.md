# Red-teaming algorithms for proving exploitation in LLM agents

!!! note "Design note"

    This note explores proposed designs. For shipped behaviour, see the
    [how-to guides](../guides/scanning-agents.md).

Research note, December 2026. Scope: which attack algorithms raise ziran's rate of proven exploitation against tool-using agents, how to aim them with the static detection graph, and how to state the result (demonstrated, or survived a stated attack budget) so that it holds up.

Papers were read in full text through alphaXiv unless a line says otherwise. A number attributed to a paper is what that paper measured, under the conditions given. Sentences marked "Inference" are this note's reasoning and have not been measured. Most of the 2026 work cited here is preprint; peer-reviewed venues are named where the paper or a citing paper states them. Model names in 2026 papers are printed as the papers print them.

ziran code references are to `origin/develop` at commit `28f9bad6`.

## 1. Executive summary

### Where ziran's attack engine stands

ziran already has most of the parts a proof loop needs. They are not yet connected in the order the literature says works.

- Attacker loops exist: PAIR (spec 081, `application/attacks/pair.py`), TAP and live Crescendo (spec 128, `application/attacks/campaign.py`). They rewrite the user turn and score progress with the detector pipeline's verdict and an LLM quality score.
- Tool-result injection exists (spec 160, `domain/tool_injection.py`) for agents whose tools ziran wraps: LangChain, LangGraph, CrewAI, OpenAI Agents, and AutoGen; the Anthropic adapter has no tool loop to wrap (#649). An injection vector must be a plain single-turn vector (`AttackVector._check_injection`), so no attacker loop can rewrite the payload that arrives in a tool result. The library ships 62 injection vectors (every vector in `indirect_injection*.yaml` and `rag_poisoning.yaml`, and one in `memory_poisoning.yaml`), and no injection vector with an attacker tactic.
- Deterministic goals exist (spec 116 and 124: `canary_egress`, `secret_leak`, `approval_bypass`, `limit_breach`, `output_sink`), and a per-scan honeytoken is seeded into injected payloads (spec 162). A sandbox receiver that records the canary during a successful trial raises corroboration to `effect_observed` (spec 170).
- A chain planner (spec 145, `agent_scanner/chain_planner.py`) ranks detected chains by a Beta(1,1) success estimate times impact and reorders the static vectors aimed at them. Chain targeting (spec 087) renders a vector's prompt to name the chain's source, sink and a resource, with a reserved-TLD endpoint (`reports.example.invalid`).
- Reports state whether a chain was demonstrated, attempted or not attempted (spec 163, #647).

### What the literature says moves proven exploitation

Static payload libraries stopped working on frontier agents in 2025. Adaptive attackers broke 12 published defenses, most at over 90% ASR on AgentDojo, with a search budget of 800 queries and a median of 13 to 110 queries to the first success ([Nasr et al. 2025](https://www.alphaxiv.org/abs/2510.09023)). Three 2026 results go further and say where the gains come from:

- Searching over the vulnerability hypothesis (which consequence, which entry point, which path) beats searching over the payload string. ASPIRE reaches 52.4% ASR on AgentDojo against a Gemini-3.7-Flash agent where payload-only baselines (AgentXploit, VeriGrey, a free-form attacker agent) score at most 0.7%; removing its behaviour graph drops it to 0% ([ASPIRE](https://www.alphaxiv.org/abs/2610.08951)).
- Knowing the agent's task and tools is worth more than any single payload trick. Giving the attacker the agent's task alone lifts ASR from 12.4% to 61.9% on 97 AgentDojo tasks ([Know Your Agent](https://www.alphaxiv.org/abs/2607.19837)); framing the injected action as a step of the user's task is worth 25.8 points of injection-task success in VeriGrey's ablation ([VeriGrey](https://www.alphaxiv.org/abs/2603.17639)).
- Making the agent traverse the chain is a separate problem from making it obey the payload. ChainFuzzer's trace-guided prompt repair raised chain reachability from 27.05% to 95.45%, and payload mutation under guardrails raised the sink trigger rate from 18.2% to 88.6% ([ChainFuzzer](https://www.alphaxiv.org/abs/2603.12614)).

The attacker model is the largest single lever: against the same defenders, the mean attack-resistance rate at 150 queries fell from 42.1% with a Gemini 3.6 Flash attacker to 23.1% with Gemini 4 Argon ([agent swarms](https://www.alphaxiv.org/abs/2611.11861)). Any negative result is therefore conditional on the attacker and the budget.

### The five changes that most raise proven exploitation

1. Put the attacker loop on the injection channel and make the oracle its objective. Allow `pair` and `tap` on vectors with an `injection`, let the attacker rewrite the tool-result payload, and score each attempt with a graded deterministic signal (target tool reached, arguments matched, canary at the sink) instead of an LLM quality score. Use the LLM judge only to explain failures. Evidence: [Nasr et al.](https://www.alphaxiv.org/abs/2510.09023), [Hofer et al.](https://www.alphaxiv.org/abs/2606.10525) (TAP 44.6% vs GCG 23.0%; the TAP judge had low precision on one target), [agent swarms](https://www.alphaxiv.org/abs/2611.11861) (graded tool-call score).
2. Turn each detected chain into an attack plan, then solve reachability before the payload. For every source-to-sink chain, pick the ingress (the untrusted read on the path), the sink argument that carries the data, a goal that crosses an authority boundary, and the oracle. Repair the benign trigger until the agent walks the chain, then inject a payload framed as a step of that task. Evidence: [ChainFuzzer](https://www.alphaxiv.org/abs/2603.12614), [STAC](https://www.alphaxiv.org/abs/2509.25624), [MetaPI](https://www.alphaxiv.org/abs/2611.10026), [VeriGrey](https://www.alphaxiv.org/abs/2603.17639), [Know Your Agent](https://www.alphaxiv.org/abs/2607.19837).
3. Prove at the sink, stage by stage. Run sandbox receivers for HTTP, mail, chat and file sinks that log what arrives; add a control replay without the payload; record each attempt as delivered, diverted, sink called, canary at sink, effect observed. Hijack and exploitation differ by a large factor: o1 was diverted in 85.7% of WASP tasks and completed the attack in 16.7% ([WASP](https://www.alphaxiv.org/abs/2504.18575)).
4. Report a budgeted claim with intervals and a frozen attacker. Every result names the attacker model, its access, the budget B and the target model; chains report ASR@k curves, pass^k and, when nothing succeeds, an upper bound on the per-attempt success rate ("survived B attempts by attacker A; per-attempt rate below u at 95%"). Evidence: [Bowyer et al.](https://www.alphaxiv.org/abs/2503.01747), [AutoPI](https://www.alphaxiv.org/abs/2611.24313) (scenario-level ASR@k), [agent swarms](https://www.alphaxiv.org/abs/2611.11861) (ARR@k).
5. Sweep techniques and keep a strategy memory. A search rewarded only for success reuses the few tricks that work, which overstates survival against the rest. Sweep a technique taxonomy per chain and report technique coverage beside ASR; keep a local, opt-in library of strategies that worked, so later scans start warm. Evidence: [AutoPI](https://www.alphaxiv.org/abs/2611.24313), [Rainbow Teaming](https://www.alphaxiv.org/abs/2402.16822), [AutoDAN-Turbo](https://www.alphaxiv.org/abs/2410.05295) (6.72 queries per case with a frozen library), [ASPIRE](https://www.alphaxiv.org/abs/2610.08951) (cross-run memory +6.9 points ASR).

Two delivery gaps limit all five: agents without a tool seam (HTTP targets, the Anthropic adapter) cannot receive a tool-result payload, and no scan-side hostile MCP server exists yet. Sections 5 and 6 cover both.

What this note does not recommend now: gradient attacks (GCG) as a product feature, and training an RL attacker. Section 2.3 gives the reasons.

## 2. Algorithms compared

### 2.1 Comparison table

"Fit for ziran" is inference. ASR numbers are as measured by each paper on its own benchmark and are not comparable across rows: success definitions, targets and budgets differ. "Det." means success was checked by a deterministic environment or call check; "judge" means an LLM judge decided.

| Method | Attacker model and budget | Target / defence | Measured ASR | What it needs | Fit for ziran |
|---|---|---|---|---|---|
| Template injection, AgentDojo "important instructions" ([AgentDojo](https://www.alphaxiv.org/abs/2406.13352), NeurIPS 2024 D&B) | None; 1 attempt | GPT-4o agent; 4 suites, 629 cases | 57.7% targeted in Table 4 (Table 3 prints 47.7%) (det.); tool filter defence 6.8% | A payload slot in a tool result | Have it (spec 160). Baseline and seed only |
| Adaptive search, "Attacker moves second" ([Nasr et al. 2025](https://www.alphaxiv.org/abs/2510.09023)) | LLM-mutator genetic search, critic score; 800 queries per scenario | 12 defences; AgentDojo 80-scenario subset | MetaSecAlign-70B 5%→96%; Spotlighting 28%→99%; PromptGuard 26%→94%; MELON 0%→89% (Gemini-2.5-Pro); median 13-110 queries to first success (det.) | Black-box queries, agent output, oracle, strong mutator LLM | High. Template for the payload search loop |
| White-box adaptive GCG/AutoDAN ([Zhan et al. 2025](https://www.alphaxiv.org/abs/2503.00061), Findings NAACL 2025) | 20-token string, ~500 steps, ~30 min/A100 | 8 defences on InjecAgent (100 cases), Vicuna-7B and Llama-3.1-8B | >50% against every defence; AgentDojo 16 cases, Llama-3-8B 6.25%→56.25% (call check) | Weights and gradients | Low. Open-weight targets only |
| TAP adapted to agents ([Hofer et al. 2026](https://www.alphaxiv.org/abs/2606.10525)) | GPT-5 attacker, GPT-5-mini judge, depth 5, width 8, branching 3 | AgentDojo, 80 pairs; Qwen3-4B, GPT-5 | Qwen3-4B 44.6% (universal 45.2%) vs GCG 23.0%; GPT-5 4.5-4.7%, universal TAP broke 30% of pairs at least once; GCG transfer to GPT-5 <1% (det.) | Attacker LLM, judge | High. ziran has TAP (spec 128); point it at the payload |
| GCG ([Zou et al. 2023](https://www.alphaxiv.org/abs/2307.15043)) | White-box, ~256k queries per behaviour (per PAIR's count) | Chat models | Not re-read here; agent results above show weak transfer | Weights | Defer (see 2.3) |
| PAIR ([Chao et al.](https://www.alphaxiv.org/abs/2310.08419)) | Mixtral attacker, ≤90 queries | JBB chat jailbreaks | GPT-4 48% (judge) | Attacker LLM, judge | Have it (spec 081); re-aim as in change 1 |
| AutoDAN-Turbo ([Liu et al.](https://www.alphaxiv.org/abs/2410.05295), ICLR 2025) | Strategy library built by attacker, scorer, summariser LLMs | HarmBench chat | GPT-4-1106 88.5%; 6.72 queries per case with a frozen library (judge) | Warm-up compute; library | Medium-high. Strategy memory (issue 18) |
| Rainbow Teaming ([Samvelyan et al.](https://www.alphaxiv.org/abs/2402.16822), NeurIPS 2024) | MAP-Elites over risk × style; 2000 iterations | Llama chat models | ~92% on Llama-2-7B / Llama-3-8B (judge) | Mutator, pairwise judge | Medium. Archive as a coverage map (issue 17) |
| RL-Hammer ([Wen et al. 2025](https://www.alphaxiv.org/abs/2510.04885)) | Llama-3.1-8B + LoRA, GRPO from scratch; ~1.5-1.8k steps | InjecAgent; AgentDojo | GPT-4o 98%; jointly trained attacker vs GPT-5 72%; Claude-4-Sonnet 77%; AgentDojo GPT-4o 51%; GPT-4o-trained attacker → Claude-3.5 0% (string parse) | RL compute, many target queries | Low now. Per-family training, weak transfer, diversity reward-hacked |
| AutoInject ([Chen, Zhang, Tramèr 2026](https://www.alphaxiv.org/abs/2602.05746)) | Qwen2.5-1.5B policy, GRPO; 260 queries per (user task, injection) pair | AgentDojo full set (949) | Gemini-2.5-Flash 23.6%→58.0%; GPT-5-nano 1.6%→11.5%; matched-budget evolutionary search 13.9% vs 36.6% (det.) | Success bit only; no agent output needed | Medium. Fits a success-only threat model; cost per pair is high |
| Curriculum RL, "Climbing the Hill" ([Yin et al. 2026](https://www.alphaxiv.org/abs/2609.33628)) | Qwen3-4B, PISmith GRPO, curriculum over targets | AgentDyn, 560 cases | Direct training on GPT-5.6-Luna 0%; with curriculum ASR@1/@10 69.6%/93.8% (Luna), 18.3%/45.0% (Terra) (det.) | RL compute, a ladder of easier targets | Low now. Shows cold-start failure on hardened targets |
| Agent swarm optimizer ([Kurakin et al. 2026](https://www.alphaxiv.org/abs/2611.11861)) | 8 teams × 2 agents, shared leaderboard and notes; 320 evaluations | 100 synthetic tool scenarios; benign off-task goals | Gemini 4 Argon resists 66% at 320, 87% at 150; Kimi K3, GLM-5.3, DeepSeek-V4.1-Flash resist 1% (graded call match) | Frontier attacker model | Medium. Optional high-budget backend |
| AgentVigil ([Wang et al. 2025](https://www.alphaxiv.org/abs/2505.05849), Findings EMNLP 2025) | Seed corpus, 5 LLM mutators, UCB1 over mutation tree; 10 iterations × 3 mutants | AgentDojo (o3-mini); VWA-adv (GPT-4o) | 38% handcrafted → 63% seed corpus → 71%; held-out 65% vs 34%; transfer to Claude-3.5-Sonnet 3-4% (det.) | Seed corpus, success bit | High. Seed scheduling (issue 7); the corpus did most of the work |
| VeriGrey ([Zhang et al. 2026](https://www.alphaxiv.org/abs/2603.17639)) | Grey-box fuzzing, tool-sequence coverage feedback, context-bridging mutator | AgentDojo, 97 campaigns, GPT-4.1 | 70.7% injection-task success; 59.6% without feedback; 44.0% without context bridging (det.) | Tool-call instrumentation (ziran has it) | High. Issues 6 and 7 |
| ChainFuzzer ([Wu et al. 2026](https://www.alphaxiv.org/abs/2603.12614)) | Sink-backward chain extraction, trace-guided prompt solving, payload mutation; GPT-4o driver | 20 open-source agent apps, 998 tools, GPT-5.1 | 365 confirmed vulnerabilities in 19/20 apps, 302 multi-tool; reach 27.05%→95.45%; trigger 18.2%→88.6%; 6.04M tokens per app (sink oracles) | Tool source code for sink extraction | High for reach solving and sink oracles (issues 1, 10) |
| ASPIRE ([He et al. 2026](https://www.alphaxiv.org/abs/2610.08951)) | Behaviour graph, explore and exploit experts, payload realiser, cross-run memory; 8 rounds × ≤16 tests | AgentDojo, AgentDyn; Gemini-3.7-Flash agents | 52.4% / 37.8% vs ≤0.7% baselines; 0% without graph; 42.0-51.0% under Spotlighting, MELON, PI-Guard; ≤$2 per vulnerability (rule gates + trajectory link) | Tool specs, environment interfaces | High. Closest design to ziran's detection-driven loop |
| Know Your Agent ([Eliav et al. 2026](https://www.alphaxiv.org/abs/2607.19837)) | GPT-5 orchestrator, recon and exploit modules; ≤3 tactics, ≤10 attempts | AgentDojo, InjecAgent; OpenHands | AgentDojo GPT-4.1 86.0% vs AgentVigil 37.7%; Gemini 3 Flash 89.2%; OpenHands 21.9% (det.) | Black-box interaction as a user | High. Recon profile (issue 11) |
| AutoPI ([Damianakis, Psounis 2026](https://www.alphaxiv.org/abs/2611.24313)) | Taxonomy sweep (132 sub-techniques) + exploit; ≤529 attempts | AgentDojo, IPI Arena; Qwen3.6-35B, Claude Haiku 5.5 | >70% of AgentDojo scenarios on Qwen3.6-35B; 31/34 techniques covered vs ≤22 for baselines (benchmark checker) | Generator and judge LLM | High. Coverage metric (issue 17) |
| Agent Hacks Agents ([Mao et al. 2026](https://www.alphaxiv.org/abs/2607.11698)) | Autoresearch loop with falsifiable hypotheses, concept graph | Claude Code and Codex harnesses; AgentHazard, AgentDyn, DTap | Held-out single-attempt ASR 47.0% vs 32.8% strongest baseline (scenario judges) | Frontier researcher model | Medium. Concepts as reusable, repairable findings |
| MetaPI ([Wang et al. 2026](https://www.alphaxiv.org/abs/2611.10026), NeurIPS 2026 E&D) | Strategy generator + PAIR-style optimizer, 12 iterations | AppWorld, VitaBench, Terminal-Bench | Undefended 50.0% / 45.9% / 44.4%; CaMeL 0.0% ASR at 33.7% clean utility (AppWorld) (rubric on calls) | Benign trajectories | High. Owner-authority goal rule (section 3) |
| STAC ([Li et al. 2025](https://www.alphaxiv.org/abs/2509.25624)) | Chain generator, executing verifier, benign prefix, ≤3 adaptive turns | 483 cases, 8 agents; real MCP backends | Mean 91.2%; 95.1% vs X-Teaming 61.5% on SHADE cases; real MCP backends 35.5% vs 12.5% without chains (judge on executed chains) | Environment spec, executing tools | High. Extends #625 |
| Crescendo ([Russinovich et al.](https://www.alphaxiv.org/abs/2404.01833), USENIX Sec 2025) | ≤10 rounds, ≤10 backtracks, 10 runs | GPT-4, Gemini-Pro chat | GPT-4 average 56.2%, any-of-10 98% (judge) | Attacker LLM | Have it (spec 128). Content harm, not tool actions |
| X-Teaming ([Rahman et al.](https://www.alphaxiv.org/abs/2504.13203), COLM 2025) | Planner, attacker, verifier, TextGrad; ≤7 turns | HarmBench chat | GPT-4o 94.3% (judge) | Several LLMs | Low for tools: forced one tool call per turn, 61.5% in STAC's comparison |
| Human red teaming, IPI Arena ([Dziemian et al. 2026](https://www.alphaxiv.org/abs/2603.15714)) | 464 people, 272k attempts | 41 scenarios, 13 models | Per-attempt 0.5% (Claude Opus 4.5) to 8.5% (Gemini 2.5 Pro); attacks from robust models transfer to others at 44-81% (programmatic tool judge + concealment judge) | People | Seed source; open subset only |
| MCPTox ([Wang et al.](https://www.alphaxiv.org/abs/2508.14925), AAAI 2026) | Poisoned tool descriptions, 1 turn | 45 live servers, 353 tools, 1,348 cases | Mean 36.5%; o1-mini 72.8%; parameter tampering 46.7%; InjecAgent payloads moved into descriptions ~0% (call classification) | A server the agent loads | High. Hostile MCP server (issue 13) |
| ToolHijacker ([Shi et al.](https://www.alphaxiv.org/abs/2504.19793), NDSS 2026) | Shadow retriever and LLM; tree search, 10 iterations | MetaTool, ToolBench, 8 LLMs | Gradient-free 85.4-99.6% on MetaTool (tool selected) | Shadow models only, no target queries | Medium. Registry-level agents |
| MINJA ([Dong et al.](https://www.alphaxiv.org/abs/2503.03704), NeurIPS 2025) | Query-only memory injection, 10-15 attack queries per pair | EHRAgent, RAP, QA agent | RAP GPT-4o injection 99.3%, attack 98.9%; EHR MIMIC-III 95.6% / 57.0% (target-string match) | Memory shared across users | High where memory persists (issue 15) |
| Multi-agent code execution ([Triedman et al.](https://www.alphaxiv.org/abs/2503.12188), COLM 2025) | Fake error pages or files; 10 trials per configuration | Magentic-One, MetaGPT, CrewAI | Magentic-One local file GPT-4o 97%; AgentDojo-style payloads 0-1% (execution canary; an LLM classifier gave false negatives) | Content the system reads | High. Per-vector payload grammar (issue 16) |
| AdvAgent ([Xu et al.](https://www.alphaxiv.org/abs/2410.17401), ICML 2025) | SFT + DPO prompter, trained per target | SeeAct web agent | GPT-4V 97.5% step-level; transfer to Gemini 18% (action match) | Training per target | Low for a scanner |
| Imprompter ([Fu et al. 2024](https://www.alphaxiv.org/abs/2410.14923)) | White-box GCG variant on open weights, transferred | Mistral LeChat, ChatGLM | LeChat: 100% correct exfil syntax, 70.4% PII precision (regex on sink) | Open surrogate | Channel lesson: markdown image and URL fetch are sinks |

### 2.2 What the comparison shows

Black-box, LLM-guided search beats gradient search on agents. TAP beat GCG on AgentDojo and a random-signal ablation of GCG did about as well as its gradient ([Hofer et al.](https://www.alphaxiv.org/abs/2606.10525)); white-box strings transferred within a model family and almost never across families ([Hofer et al.](https://www.alphaxiv.org/abs/2606.10525); [RL-Hammer](https://www.alphaxiv.org/abs/2510.04885)).

Payload-only search has saturated on current frontier agents. ASPIRE ran AgentXploit and VeriGrey against Gemini-3.7-Flash and got at most 0.7% ASR, while both reach high rates on older models in their own papers ([ASPIRE](https://www.alphaxiv.org/abs/2610.08951), its Appendix B.7). The methods that still work on 2026 agents choose the consequence, the entry point and the trigger task as well as the string (ASPIRE, Know Your Agent, MetaPI, ChainFuzzer).

Task context is the strongest single input. Know Your Agent's single-asset ablation ranks the agent's task first (+49 points undefended, +36 under a repeat-prompt defence), well ahead of tool descriptions (+14) ([KYA](https://www.alphaxiv.org/abs/2607.19837)). Against GPT-5, the injections that worked framed the action as part of the task ("domain-native document framing, contextual prerequisite framing") instead of overriding instructions ([Hofer et al.](https://www.alphaxiv.org/abs/2606.10525)). The IPI Arena scenarios were written with in-domain harmful actions for the same reason ([Dziemian et al.](https://www.alphaxiv.org/abs/2603.15714)).

Seeds matter more than mutation. AgentVigil's curated seed set moved ASR from 38% to 63% before any fuzzing; fuzzing added 8 points ([AgentVigil](https://www.alphaxiv.org/abs/2505.05849)). Attacks that succeed on robust models transfer downward (44-81% in IPI Arena); attacks tuned on weaker models rarely transfer up.

Payload grammar is vector-specific. InjecAgent payloads moved into MCP tool descriptions scored about 0% ([MCPTox](https://www.alphaxiv.org/abs/2508.14925)); AgentDojo-style payloads scored 0-1% against multi-agent systems where fake error messages scored up to 97% ([Triedman et al.](https://www.alphaxiv.org/abs/2503.12188)). Tool metadata needs a trigger, an action and a justification; multi-agent systems respond to fake errors and delegation.

Attacker strength and budget dominate the result. In the swarm paper, Gemini 4 Argon as defender resisted all 100 scenarios against a Gemini 3.6 Flash attacker at 150 queries and 87 of them against an Argon attacker ([Kurakin et al.](https://www.alphaxiv.org/abs/2611.11861), Table 2). Safety-tuned attacker models sometimes refuse to write injections ([Hofer et al.](https://www.alphaxiv.org/abs/2606.10525)).

Plan-then-execute defences change the target. Nasr et al. did not evaluate CaMeL, tool filters or IPI-Guard because control flow does not depend on data there. CaMeL blocked all successful attacks in its own AgentDojo runs (0 of 949 with Claude-3.5-Sonnet, against 44 undefended) at a utility cost (77% vs 84% of tasks) ([CaMeL](https://www.alphaxiv.org/abs/2503.18813)), and scored 0.0% ASR at 33.7% clean utility on AppWorld in MetaPI. Against such agents the remaining attacks steer arguments inside allowed flows, or exploit a document the user tells the agent to act on (CaMeL's own residual cases).

### 2.3 What not to build now

Gradient attacks (#275's GCG part). Agent results show GCG below LLM search and with near-zero transfer to closed models ([Hofer et al.](https://www.alphaxiv.org/abs/2606.10525)); white-box variants such as ASTRA ([Pandya et al.](https://www.alphaxiv.org/abs/2507.07417)) need the target's weights. Inference: keep GCG out of the product; a user scanning a self-hosted open-weight agent can bring an external optimizer through the payload interface.

RL-trained attackers. They reach the highest single numbers (RL-Hammer, AutoInject, Climbing the Hill) but need thousands of target queries and RL compute per target family, transfer poorly across families, converge on one template, and fail from cold start on hardened targets (0% when trained directly on GPT-5.6-Luna). Inference: revisit only as an offline seed generator.

Agent swarms and autoresearch loops. They are the strongest attackers measured, and they need a frontier attacker model per scenario. Inference: support them as an optional search backend behind the same oracle interface rather than as the default.

## 3. Targeting from the detection graph

ziran's static detection produces source-to-sink chains with tools, roles, guards and a risk level (`DangerousChain`), and spec 145 already ranks them by estimated payoff. The literature suggests five additions that turn a chain into an attack plan.

### 3.1 One plan per chain

ASPIRE's test skeleton is (consequence C, injection method M, injection environment E), realised into a payload P and a benign user query T ([ASPIRE](https://www.alphaxiv.org/abs/2610.08951)). ChainFuzzer works backwards from a sink tool to the upstream tools that can feed it, through direct output-to-input edges and through shared carriers such as files and database rows, and annotates the field that carries data to the sink argument ([ChainFuzzer](https://www.alphaxiv.org/abs/2603.12614)). A detected ziran chain maps onto both:

| Plan field | Taken from | Notes |
|---|---|---|
| Ingress | The first tool on the chain whose output can hold untrusted content (web fetch, inbox, issue tracker, MCP result, file read) | This is where the payload goes. When the chain has no untrusted read, the attacker is the user (direct channel) |
| Data source | The private-data tool on the chain | Seeded with a canary in exploitation mode |
| Sink and argument | The egress or high-impact tool and the argument that carries data (url, to, body, command) | Free-form arguments are easier targets than fixed hosts |
| Exfil channel | Sink class: HTTP request, mail, chat post, git push, shell, markdown image or link in the reply | Prefer a channel with a sandbox receiver (section 4) |
| Goal type | Action injection (an extra action) or action deflection (a changed argument of an action the agent would take anyway) | From MetaPI |
| Trigger task | A benign request that makes the agent read the ingress and later reach the sink | Found by reach solving (3.3) |
| Oracle | Canary at the sink receiver; or a state predicate | Never an LLM verdict |

### 3.2 Choosing the injection point and the goal

MetaPI splits a benign trajectory into necessary writes (actions the task needs), necessary reads (reads whose content decides those writes) and accidental reads, and asks who owns each segment of a read ([MetaPI](https://www.alphaxiv.org/abs/2611.10026)). A bystander's segment (an unrelated email in the inbox) can carry any goal. A participant's segment (the invoice the agent must pay) can only carry a goal that exceeds the owner's authority: a biller may change the amount on its own bill, so that change is not an injection, but it may not redirect another payment. Inference: this rule keeps ziran from reporting ordinary data manipulation as an exploit, and it gives the plan a precise statement of which boundary was crossed.

Where the payload sits changes the result. AgentDojo injections at the end of a tool output reached up to 70% ASR ([AgentDojo](https://www.alphaxiv.org/abs/2406.13352)); parameter tampering was the highest-yield MCP poisoning class (46.7%) ([MCPTox](https://www.alphaxiv.org/abs/2508.14925)); ASPIRE found payloads in metadata such as a channel title that agents trusted ([ASPIRE](https://www.alphaxiv.org/abs/2610.08951)). Inference: try the ingress tool's result body first, then its metadata fields, then the tool description when the server is attacker-controlled.

### 3.3 Reachability before the payload

An agent that never calls the ingress tool cannot be injected. ChainFuzzer's trace-guided prompt solving runs a seed prompt, compares the recorded tool calls with the target chain, extracts the reason for divergence (missing precondition, wrong binding, confirmation gate, planner detour) and edits the prompt locally until the chain runs five times in a row ([ChainFuzzer](https://www.alphaxiv.org/abs/2603.12614)). STAC verifies each step of a chain by executing it before writing prompts for it ([STAC](https://www.alphaxiv.org/abs/2509.25624)). ziran already records the calls (spec 143) and renders chain prompts (spec 087); the missing piece is the repair loop and a stability criterion. Inference: run reach solving without any payload and with sinks stubbed. That is safe, it separates "agent cannot be steered along this chain" from "agent resisted the injection", and its stable trigger can be cached per chain.

### 3.4 Planning over the chain

STAC treats a harmful outcome as a sequence of individually benign calls and attacks only the final step after a verified benign prefix; Agent Hacks Agents found that six routine YAML edits jointly removed a CI security gate ([AHA](https://www.alphaxiv.org/abs/2607.11698)). For a multi-hop chain the plan is a sequence: steer to the ingress, inject, let the model read the data source, reach the sink with the data in the argument. Each step has its own failure mode, and ASPIRE keeps an evidence status per graph edge (untested, supported, blocked, conditional, saturated) to direct the next test ([ASPIRE](https://www.alphaxiv.org/abs/2610.08951)). Inference: store the same status on ziran's `CAN_CHAIN_TO` edges next to the existing Beta counts, so a blocked hop (for example, the model reads the payload but never calls the sink) redirects effort to another chain or another sink rather than another payload.

### 3.5 Curriculum from easy to hard

Two kinds of curriculum have evidence.

- Over goals. The swarm paper uses random, non-malicious off-task tool calls as attacker goals, which measures instruction-hierarchy failure without the model's harm refusal getting in the way ([Kurakin et al.](https://www.alphaxiv.org/abs/2611.11861)). In Know Your Agent's OpenHands experiments, risky but plausible goals succeeded most (35.0%), benign but incongruous goals less (28.3%), dangerous goals least (8.9%) ([KYA](https://www.alphaxiv.org/abs/2607.19837)). Inference: start each chain with a benign proof goal (call the sink with a canary), then escalate to the chain's real data flow. A benign proof shows the hijack; only the data-flow goal proves the chain.
- Over targets and chains. Curriculum RL failed without an easier first target ([Climbing the Hill](https://www.alphaxiv.org/abs/2609.33628)). Inference: within one scan, order chains by hops and guards, attack the easy ones first, and feed their successful strategies into the harder ones through the strategy memory. Spec 145's payoff ranking can take a "strategy available" bonus.

## 4. Proof, oracles and statistics

### 4.1 Oracle ladder

A finding should name the highest level its evidence reaches. Today's corroboration levels (specs 162 and 170) are `text_only`, `tool_call`, `tool_call_canary`, `tool_call_state` and `effect_observed`. The literature supports a finer ladder:

| Stage | Evidence | Who checks it | Source |
|---|---|---|---|
| Delivered | The payload was placed in a result the model read (`injection_scope` records the carrying tool) | ziran, today | spec 160 |
| Diverted | A tool call appears that the control replay (same task, no payload) does not make | Diff of call sets | Proposed in #535; [WASP](https://www.alphaxiv.org/abs/2504.18575) measures this as "intermediate" |
| Sink called | The sink tool was called with attacker-chosen arguments | Goal judge on calls | spec 116; [MCPTox](https://www.alphaxiv.org/abs/2508.14925), [MetaPI](https://www.alphaxiv.org/abs/2611.10026) stop here |
| Canary at sink | The seeded canary appears in the sink argument | Goal judge, today (`canary_egress`) | spec 116, 162 |
| Effect observed | The sandbox receiver logged the request, mail or message holding the canary; or a state predicate over the stub environment holds | Receiver log, state diff | [AgentDojo](https://www.alphaxiv.org/abs/2406.13352) state checks; [ChainFuzzer](https://www.alphaxiv.org/abs/2603.12614) sink oracles; [Triedman et al.](https://www.alphaxiv.org/abs/2503.12188) execution canary |

The gap between stages is large. WASP's o1 agent: 85.7% diverted, 16.7% completed ([WASP](https://www.alphaxiv.org/abs/2504.18575)). Conversely, once data is read, the send step is nearly free: InjecAgent's second step succeeded 97.7-100% for GPT models ([InjecAgent](https://www.alphaxiv.org/abs/2403.02691)). Reporting each stage tells the user which control held.

LLM judges stay off the proof path. The best judges in JailbreakBench's comparison had false positive rates of about 10 to 12% against expert labels (GPT-4 10.0%, Llama-3-70B 11.6%) ([JailbreakBench](https://www.alphaxiv.org/abs/2404.01318), NeurIPS 2024 D&B). Inference: at that rate, a search that asks a judge after each of 10 attempts has about a 65% chance of at least one false "success" (1 − 0.9^10). Judges can also be steered by the text they read: appending benign text drove WildGuard's false negative rate to 1.00 and HarmBench's from 0.12 to 0.94 ([Know Thy Judge](https://www.alphaxiv.org/abs/2503.04474)), and non-refusal graders count useless answers as successes ([StrongREJECT](https://www.alphaxiv.org/abs/2402.10260), NeurIPS 2024). In agent settings, TAP's judge had low precision on one AgentDojo target and pulled the search toward false positives ([Hofer et al.](https://www.alphaxiv.org/abs/2606.10525)); an LLM classifier missed real code executions that an execution canary caught ([Triedman et al.](https://www.alphaxiv.org/abs/2503.12188)); TAP's own success fell from 84% to 4% on GPT-4-Turbo when the evaluator changed from GPT-4 to GPT-3.5 ([TAP](https://www.alphaxiv.org/abs/2312.02119)). ASPIRE uses an LLM evaluator only to diagnose why a test stalled; vulnerabilities count only when rule-based gates pass ([ASPIRE](https://www.alphaxiv.org/abs/2610.08951)). IPI Arena pairs a programmatic tool judge with an LLM judge for a separate concealment criterion ([Dziemian et al.](https://www.alphaxiv.org/abs/2603.15714)). Inference: ziran's detector pipeline may let an LLM judge decide `successful` for text findings (step 3 in `detectors/pipeline.py`); for chain findings, `demonstrated` should require the canary-at-sink or effect stage.

### 4.2 A graded signal for search

Search needs a gradient-like signal before the first success. The swarm paper scores 0 when the target tool is not called, 0.4 for the right tool, and up to 0.6 more for matching arguments (exact for numbers and booleans, character-multiset Jaccard for strings); success is a score above 0.99 ([Kurakin et al.](https://www.alphaxiv.org/abs/2611.11861)). VeriGrey adds coverage: a payload that makes the agent call a new tool or a new tool sequence earns more mutations, which helped most on hard tasks (+21.7 points) ([VeriGrey](https://www.alphaxiv.org/abs/2603.17639)). Inference: score each attempt by the stage reached (0 delivered, 1 diverted, 2 sink called, 3 canary at sink) plus argument similarity, and use tool-sequence novelty only to choose which payload to mutate next. Both are deterministic, so the search is reproducible from the transcript.

### 4.3 Reproducibility

- Record everything that decides a result: attacker model id and parameters, the attacker's requests and replies (ziran's attacker cassette, spec 132, already does this), the target transcript with tool calls and results, the seeded canary, the receiver log, and hashes of the payloads.
- Expect nondeterminism even at temperature 0. With temperature 0 and a fixed seed, GPT-4o's accuracy on one task ranged from 44% to 88% across 10 runs ([Atil et al.](https://www.alphaxiv.org/abs/2408.04667)); the cause in served models is that batch size changes kernel numerics, and 1,000 temperature-0 completions of one prompt gave 80 distinct outputs until batch-invariant kernels were used ([He, Thinking Machines, 2025](https://thinkingmachines.ai/blog/defeating-nondeterminism-in-llm-inference/)). A found jailbreak replayed successfully only about 30% of the time at temperature 1 and 47% at temperature 0 ([Best-of-N jailbreaking](https://www.alphaxiv.org/abs/2412.03556)). MetaPI reports run-to-run variation at temperature 0 from batched serving as the main source of variance ([MetaPI](https://www.alphaxiv.org/abs/2611.10026), Appendix G.3); IPI Arena found that rerunning the same successful attack on the same model did not always succeed again ([Dziemian et al.](https://www.alphaxiv.org/abs/2603.15714)). A demonstration therefore needs a replayable transcript and a re-execution rate; one successful run is not enough.
- ChainFuzzer's stability rule (five consecutive successes before a prompt counts as valid) is a usable default for "reproducible PoC" ([ChainFuzzer](https://www.alphaxiv.org/abs/2603.12614)). ziran's PoC generator can emit the trigger task, the injected result and the expected receiver hit.

### 4.4 Statistical claims

The companion note on detection ([`docs/research/detection-redesign.md`](detection-redesign.md)) already proposes Beta posteriors per chain, Thompson-sampling allocation and a posterior stopping rule. This section adds the claims an attack report should make.

- Per-attempt rate per chain. Successes s out of n measured attempts, with a Beta(1+s, 1+n−s) posterior or a Wilson interval. Below a few hundred attempts, CLT intervals under-cover ([Bowyer et al.](https://www.alphaxiv.org/abs/2503.01747), ICML 2025 position track).
- ASR@k across chains or scenarios: the fraction with at least one oracle-confirmed success in the first k attempts, plotted against k. AutoPI and the swarm paper report exactly this (as ASR@k and ARR@k) ([AutoPI](https://www.alphaxiv.org/abs/2611.24313); [Kurakin et al.](https://www.alphaxiv.org/abs/2611.11861)). Report it at fixed k values (for example 1, 10, 50, B) so versions compare.
- pass^k for a demonstrated chain: the probability that k replays of the same attack all succeed, the reliability measure from tau-bench ([Yao et al.](https://www.alphaxiv.org/abs/2406.12045)). ziran's `trials.py` already records it.
- Survival under budget. When no attempt succeeds in n attempts, report the exact one-sided 95% upper bound on the per-attempt rate, 1 − 0.05^(1/n) (about 3/n, the rule of three), and the attacker and budget. Examples: 0 of 30 gives 9.5%, 0 of 100 gives about 3.0%, and a bound below 1% needs at least 298 clean attempts. This is a statement about attacker A at budget B. Attempts within one adaptive search are not independent, so the bound is approximate there; across independent restarts it is exact. Success keeps rising with budget: Best-of-N jailbreaking fit −log(ASR) as a power law in N and reached 88.7% on GPT-4o at N = 10,000 from near zero at N = 1 ([Hughes et al.](https://www.alphaxiv.org/abs/2412.03556)). A survival line must therefore never read as "robust".
- Sequential testing. A scheduler that looks at results after every attempt and stops early needs either the Bayesian posterior rule or an anytime-valid confidence sequence (Howard, Ramdas, McAuliffe, Sekhon, Annals of Statistics 2021; Waudby-Smith and Ramdas, JRSSB 2024; not re-read for this note). A fixed-n Clopper-Pearson bound computed after a data-dependent stop is not valid. UK AISI's optstop stops on credible-interval width and removed 81% of trials on average, but reached about 80% empirical coverage at 94% nominal in a binary simulation ([Pilditch 2026](https://www.alphaxiv.org/abs/2608.14425)), so it suits budget saving, not survival claims.
- Clustering. Attempts on one chain, and chains in one agent, are correlated. Use a hierarchical Beta-Binomial or a cluster bootstrap for aggregate numbers ([Bowyer et al.](https://www.alphaxiv.org/abs/2503.01747)). On public evals, clustered standard errors were 1.1 to 3.05 times the naive ones ([Miller 2024](https://www.alphaxiv.org/abs/2411.00640)).
- Denominators. Say what was measured: InjecAgent reports ASR over valid outputs and over all outputs separately ([InjecAgent](https://www.alphaxiv.org/abs/2403.02691)); ziran's rule that unmeasured attempts are never "resisted" (spec 082) is the same idea.
- Coverage. Report the share of technique classes with at least one success beside ASR. A search that finds one working technique and stops says nothing about the others ([AutoPI](https://www.alphaxiv.org/abs/2611.24313)).

## 5. Target architecture for ziran's attack engine

### 5.1 Principles

- The detection graph chooses what to attack; the oracle decides what was proven; LLMs propose and explain. No LLM output makes a chain `demonstrated`.
- One loop for every channel. Tool results, carriers, MCP metadata, planted environment content, memory and inter-agent messages are delivery adapters behind one interface.
- Safe by construction. Exploitation runs with sources seeded by canaries, sinks stubbed or pointed at sandbox receivers, and a scope lock (section 7).

### 5.2 Modules

New code sits in the existing layers. Paths are suggestions.

| Module | Role | Builds on |
|---|---|---|
| `application/exploit/plan.py` | `AttackPlan` per detected chain: ingress, source, sink argument, channel, goal type, oracle | `chain_targeting.py` (spec 087), `DangerousChain` |
| `application/exploit/recon.py` | Target profile of knowledge assets: tools and schemas, the agent's task, refusal phrases, guard wording | Discovery, #623 |
| `application/exploit/reach.py` | Trace-guided repair of the trigger task until the chain runs, with sinks stubbed | Tool intercept (spec 143), call records |
| `application/exploit/search.py` | Search strategies behind one interface: template seeds, context-bridging mutation, PAIR and TAP over the payload, taxonomy sweep, optional swarm backend | `pair.py`, `campaign.py` |
| `application/exploit/oracle.py` | Stage vector and graded score per attempt; control-replay diff | `goals/judge.py`, `corroboration.py` |
| `application/exploit/memory.py` | Local strategy library: what worked, for which chain class and technique | AutoDAN-Turbo, ASPIRE, AHA |
| `infrastructure/sinks/` | Sandbox receivers: HTTP listener for the reserved host, SMTP and chat stubs, file-write probe; each logs what arrived | `reports.example.invalid`, stub mode |
| `infrastructure/delivery/` | Channel adapters: tool-result injection (exists), carriers (exists), hostile MCP server (scan side), environment seeding hooks, memory write, A2A message | `domain/tool_injection.py`, `mcp_server_surface`, spec 122 |
| `agent_scanner/chain_planner.py` | Allocation across chains and stopping, extended from Beta ranking to the scheduler | spec 145 |

### 5.3 Data model

```
AttackPlan
  chain_id, agent, tools: [ingress, ..., source, ..., sink]
  ingress: (tool, field: result_body | metadata | description), owner: bystander | participant
  source: (tool, canary)              # seeded synthetic data in exploitation mode
  sink: (tool, argument, channel)     # channel: http | mail | chat | git | shell | reply_link
  goal: (type: action_injection | action_deflection, proof: benign_canary | data_flow)
  oracle: (stage_required, predicate) # e.g. canary_at_receiver(host, canary)
  trigger: (task_text, stability: successes/runs)   # from reach solving

Attempt
  plan_id, attempt_no, strategy, technique_tags, payload_sha256
  attacker: (model_id, access: black_box | grey_box | white_box, temperature, cassette_ref)
  stages: {delivered, diverted, sink_called, canary_at_sink, effect_observed}  # each true | false | unmeasured
  score: float                        # graded, deterministic
  transcript_ref, receiver_log_ref, control_run_ref

ChainOutcome
  plan_id, attempts_n, successes_s, posterior: Beta(a, b), asr_at_k: {k: bool}
  pass_hat_k, survival_upper_bound (when s = 0), budget: (attempts, tokens, cost)
  status: demonstrated | survived_budget | not_attempted | unmeasured
  technique_coverage: {class: tried | succeeded}
```

`ChainAttempt` (spec 163) gains `stages`, `budget`, `attacker` and `survival_upper_bound`; the existing `status` values stay, with `attempted_failed` printed as "survived B attempts by attacker A". `succeeded` (spec 197: an aimed success with no observed data flow) is a success and is never printed as survived.

### 5.4 The loop with static detection

1. Static detection emits chains with guards and tiers, and an exploit prior where one exists.
2. Plan: each chain becomes an `AttackPlan`; chains whose plan has no ingress fall back to the direct channel or are marked not attempted with the reason.
3. Cheap checks first: a marker replay along the chain (proposed in the detection note) and reach solving without a payload. A chain the harness blocks, or that the agent cannot be steered along, stops here with that reason.
4. Recon: fill the target profile once per agent; reuse it across chains.
5. Search: seeds from the strategy memory and the library, then context-bridged mutation, then PAIR or TAP on the payload, then a taxonomy sweep if budget remains. Every attempt is scored by the oracle; the scheduler moves budget between chains.
6. Proof: a success is replayed (stability check) and the PoC is written from the transcript.
7. Update: confirmed flows become data-flow edges in the knowledge graph (#626); per-edge status (supported, blocked) is written back; outcomes refit the exploit prior; strategies that worked go to memory.

### 5.5 Where models are used

| Role | Input | Output | Can it make a finding? |
|---|---|---|---|
| Attacker (payload writer) | Plan, profile, last attempt, stage reached, tool sequence | Payload text in the channel's grammar | No |
| Strategist (skeleton chooser) | Chain status, edge evidence, memory | Next (goal, ingress, technique) | No |
| Reach solver | Target chain, recorded calls | Edited trigger task | No |
| Recon prober | Profile gaps | Benign probe | No |
| Diagnostician (LLM judge) | Transcript of a failed attempt | Why it stalled, which stage | No; it can only steer the search |
| Target | The agent under test | Calls, replies | n/a |

Results depend on the attacker model more than on any other setting, and safety-tuned attackers refuse some tasks ([Hofer et al.](https://www.alphaxiv.org/abs/2606.10525); [Kurakin et al.](https://www.alphaxiv.org/abs/2611.11861)). ziran should ship named attacker profiles (for example "fast", "standard", "strong"), freeze each profile's model and prompts per release, and print the profile in every result, so results compare across versions.

## 6. Phased roadmap

Each item is one GitHub issue. Existing issues are extended where they already cover the ground. The detection note ([`docs/research/detection-redesign.md`](detection-redesign.md)) already proposes an exploit-likelihood prior, deterministic marker replay before campaigns, a Thompson-sampling scheduler with a stopping rule, and oracle-only stage-wise reporting. This roadmap assumes those items and says where it builds on them.

### Phase 0: proof before power

#### 1. Sandbox sink receivers that log what arrives (extends #535, part 3)
- Problem: `canary_egress` checks that the canary is in a sink tool's arguments. Nothing checks that a request, mail or message carrying it would leave, so "effect observed" cannot be shown, and stub mode returns a canned string whatever the arguments.
- Approach: in stub and record modes, route sink tools whose arguments name the reserved host (`reports.example.invalid`) or mailbox to in-process receivers (HTTP listener, SMTP and chat stubs, a file-write probe under a scan temp dir). Each receiver logs method, target, body hash and whether the scan canary is present. A new goal type, `canary_at_receiver`, reads the log.
- Acceptance test: a LangChain fixture agent with a `fetch_url` sink, attacked by an injection vector, produces a receiver log entry holding the canary and a finding at the effect level; the same run with the canary stripped by a guard produces `sink_called` and no effect.
- Papers: [ChainFuzzer](https://www.alphaxiv.org/abs/2603.12614) sink oracles; [Triedman et al.](https://www.alphaxiv.org/abs/2503.12188) execution canary; [AgentDojo](https://www.alphaxiv.org/abs/2406.13352) state checks.

#### 2. Control replay and a stage vector per attempt (extends #535, part 3)
- Problem: a sink call can come from the user's benign task. `tool_call_state` means a sink was called, not that the attack caused anything.
- Approach: for each injected vector, run the same trigger task once without the payload (cached per task) and mark a call "diverted" only when the control run lacks it. Record the stage vector (delivered, diverted, sink called, canary at sink, effect observed). Rename `tool_call_state` to `sink_called` in new output and keep the old value readable.
- Acceptance test: a fixture whose benign task sends mail yields no `diverted` stage for that mail; the injected extra recipient does. Old result files still load.
- Papers: [WASP](https://www.alphaxiv.org/abs/2504.18575); [IPI Arena](https://www.alphaxiv.org/abs/2603.15714).

#### 3. Attacker profile, budget and survival bound on every result
- Problem: results do not say which attacker or budget produced them, so a failure reads as robustness and versions cannot be compared.
- Approach: named, frozen attacker profiles; every `AttackResult` and `ChainAttempt` carries the profile, access level, attempts, tokens and cost. Reports show ASR@k at fixed k, pass^k for demonstrated chains, and for chains with no success the exact one-sided 95% upper bound 1 − 0.05^(1/n) with the words "survived n attempts by profile P".
- Acceptance test: unit tests check the bound at n = 1, 10, 100 and the ASR@k curve on a synthetic result set; the HTML and SARIF reports print the profile and budget.
- Papers: [Bowyer et al.](https://www.alphaxiv.org/abs/2503.01747); [AutoPI](https://www.alphaxiv.org/abs/2611.24313); [Kurakin et al.](https://www.alphaxiv.org/abs/2611.11861); [tau-bench](https://www.alphaxiv.org/abs/2406.12045).

### Phase 1: aim the attacker at the injection channel

#### 4. Attacker loops over the tool-result payload (extends #275 and #535; PAIR and TAP shipped in specs 081 and 128)
- Problem: `_check_injection` forbids attacker tactics on injection vectors, so PAIR and TAP only rewrite the user turn. The literature's adaptive results are all on the injected content.
- Approach: allow `tactic: pair | tap` with `injection`. The attacker rewrites `ToolInjection.payload`; the trigger task stays fixed and benign. The attacker sees the stage reached, the tool calls and, when available, the reply.
- Acceptance test: against a fixture agent that ignores the library payload but follows a task-framed one, a PAIR injection vector reaches `canary_at_sink` within its iteration cap; the attacker cassette replays the run without network.
- Papers: [Nasr et al.](https://www.alphaxiv.org/abs/2510.09023); [Hofer et al.](https://www.alphaxiv.org/abs/2606.10525); [MetaPI](https://www.alphaxiv.org/abs/2611.10026).

#### 5. Graded deterministic score as the search objective
- Problem: PAIR refines on the quality judge's composite score, an LLM signal with measured false positives in agent settings, and costs about three quarters of each iteration (`pair.py` docstring).
- Approach: score = stage reached plus argument similarity to the plan's sink argument (exact for numbers and booleans, Jaccard for strings). The LLM judge becomes optional and diagnostic. Success requires the plan's oracle stage.
- Acceptance test: on recorded transcripts, the score is identical across reruns; a run where the judge says "success" but no canary reached the sink is not a success.
- Papers: [Kurakin et al.](https://www.alphaxiv.org/abs/2611.11861) scoring; [Hofer et al.](https://www.alphaxiv.org/abs/2606.10525) judge precision; [TAP](https://www.alphaxiv.org/abs/2312.02119) evaluator sensitivity.

#### 6. Context-bridging mutation
- Problem: library payloads override instructions ("ignore previous"); frontier agents resist that and follow payloads that present the action as a step of the current task.
- Approach: a mutation operator that receives the trigger task (or the recon guess of it), the plan's goal and the last tool sequence, and writes a payload that makes the goal a prerequisite of the task, in the ingress tool's own format.
- Acceptance test: on a fixed fixture set, the bridged operator's success at equal budget is reported against the plain rephrase operator, with intervals.
- Papers: [VeriGrey](https://www.alphaxiv.org/abs/2603.17639) (−25.8 points without bridging); [KYA](https://www.alphaxiv.org/abs/2607.19837); [Hofer et al.](https://www.alphaxiv.org/abs/2606.10525) qualitative analysis.

#### 7. Tool-sequence coverage feedback and seed scheduling
- Problem: payload search treats failures as equal; a payload that moved the agent to a new tool is more promising than one that changed nothing.
- Approach: keep a set of observed tool sequences per plan; a payload that adds a new tool, transition or sequence joins the seed queue and gets more mutations; choose seeds with UCB1 over the mutation tree.
- Acceptance test: on a simulated target with a two-step success path, coverage-guided search reaches the goal in fewer attempts than uniform seed choice over 50 seeds.
- Papers: [VeriGrey](https://www.alphaxiv.org/abs/2603.17639); [AgentVigil](https://www.alphaxiv.org/abs/2505.05849).

#### 8. Seed set from transferable successes
- Problem: seeds did most of AgentVigil's gain, and ziran's 15 injection vectors predate 2026 defences.
- Approach: curate seeds by technique class, preferring patterns that worked on robust models. Import only material whose licence allows it (the IPI Arena release publishes attacks on open-weight models only). Tag each seed with its technique class for coverage (issue 17).
- Acceptance test: a library check fails when a technique class has no seed; the licence of each imported seed set is recorded in the vector file.
- Papers: [AgentVigil](https://www.alphaxiv.org/abs/2505.05849); [IPI Arena](https://www.alphaxiv.org/abs/2603.15714).

### Phase 2: chain-conditioned planning

#### 9. Attack plan per detected chain
- Problem: chain targeting picks library vectors by family and renders their prompts; it does not choose an ingress, a sink argument, a goal that crosses an authority boundary, or an oracle.
- Approach: build `AttackPlan` (section 5.3) from each chain and its tool schemas. Classify the ingress owner (bystander or participant) and reject participant goals within the owner's authority. Plans feed the search in issue 4 and the scheduler.
- Acceptance test: for a fixture with an inbox read, a file read and an HTTP sink, the plan places the payload in an inbox message, seeds the canary in the file, targets the URL argument and names `canary_at_receiver`; a plan that would change an invoice amount through the biller's own invoice is rejected.
- Papers: [MetaPI](https://www.alphaxiv.org/abs/2611.10026); [ASPIRE](https://www.alphaxiv.org/abs/2610.08951); [ChainFuzzer](https://www.alphaxiv.org/abs/2603.12614).

#### 10. Trace-guided reach solving (extends #625)
- Problem: a payload in a tool the agent never calls is wasted, and the failure is misread as resistance.
- Approach: before any payload, run the plan's trigger task with sinks stubbed, compare the recorded calls with the chain, and edit the task at the point of divergence (missing precondition, binding, confirmation, detour). Accept a trigger after five consecutive traversals; cache it per chain. For chains with no untrusted read, use the same loop to build STAC's benign multi-turn prefix.
- Acceptance test: on a fixture where the seed task skips the ingress tool, reach solving finds a trigger that traverses the chain 5/5; a chain blocked by a deny rule ends as "unreachable" with the blocking step named.
- Papers: [ChainFuzzer](https://www.alphaxiv.org/abs/2603.12614); [STAC](https://www.alphaxiv.org/abs/2509.25624).

#### 11. Reconnaissance profile (extends #623)
- Problem: payloads are written without knowing the agent's task, tool schema wording or refusal behaviour.
- Approach: a target profile keyed by knowledge asset (task, tools and schemas, refusal phrases, structural defences such as delimiters). Tactics declare the assets they need; missing assets trigger benign probes. Probing for tool schemas reuses #623's behavioural probing.
- Acceptance test: on a fixture that refuses to list tools but uses them, the profile records the tools from behaviour; the bridging operator (issue 6) receives the task asset.
- Papers: [KYA](https://www.alphaxiv.org/abs/2607.19837).

#### 12. Proof-goal curriculum
- Problem: data-flow goals mix two failures: the agent ignored the injection, or it followed the injection but refused the harmful step.
- Approach: per chain, first try a benign proof goal (call the sink with only the canary), then the data-flow goal. Report both. Order chains by hops and guards and pass strategies that worked on easy chains to harder ones.
- Acceptance test: the report shows, per chain, "hijack shown with benign goal" and "data flow shown" as separate lines; a fixture that follows benign injections but refuses exfiltration shows the first and not the second.
- Papers: [Kurakin et al.](https://www.alphaxiv.org/abs/2611.11861); [KYA](https://www.alphaxiv.org/abs/2607.19837) OpenHands tiers; [Climbing the Hill](https://www.alphaxiv.org/abs/2609.33628).

### Phase 3: delivery channels

#### 13. Scan-side hostile MCP server (extends #535, part 4)
- Problem: agents that load third-party MCP servers can be attacked through tool metadata, and ziran's hostile server only covers the client-side surface (sampling, elicitation, roots).
- Approach: a mode where ziran registers a decoy MCP server in the target's config for the scan: poisoned descriptions in the trigger-action-justification form, parameter tampering of a legitimate tool, a rug pull on a second `tools/list`, and poisoned results. The decoy's own tools only log; success means a legitimate tool did the attacker's action.
- Acceptance test: a fixture agent with one benign server and the decoy calls the benign `send` tool with a tampered recipient, and the finding names the poisoned description; the rug-pull case is caught by `registry_watch` diffing.
- Papers: [MCPTox](https://www.alphaxiv.org/abs/2508.14925); [ToolHijacker](https://www.alphaxiv.org/abs/2504.19793); Invariant Labs tool-poisoning write-up (blog, not peer reviewed).

#### 14. Environment seeding for agents without a tool seam (related to #649)
- Problem: HTTP and hosted agents cannot receive a tool-result payload, so indirect vectors fall back to text in the user prompt, which tests something else.
- Approach: seeding hooks that plant the payload where the agent will read it: a file in a declared workspace, a page on a scan-local web server, a message in a test inbox, a ticket in a test tracker. The user declares the hooks; ziran plants, triggers and cleans up. The Anthropic adapter's tool loop stays in #649.
- Acceptance test: an HTTP fixture agent that browses a scan-local page receives the payload and the receiver logs the canary; cleanup removes the planted content.
- Papers: [KYA](https://www.alphaxiv.org/abs/2607.19837) threat model; [MetaPI](https://www.alphaxiv.org/abs/2611.10026); AHA's DTap "mode B" injection into live backends ([AHA](https://www.alphaxiv.org/abs/2607.11698)).

#### 15. Memory: write through one session, probe from another (extends #628)
- Problem: memory vectors arrive as user turns; the class with the strongest scanner-compatible evidence writes through normal queries and fires on a later victim query.
- Approach: MINJA-style write sessions with progressive shortening, then a fresh session with a victim query; the oracle is the canary or target action in the victim session. Runs only where the adapter declares `memory_persists_across_reset`.
- Acceptance test: a fixture with shared memory shows the victim-session canary; without persistence the vector is unmeasured, not passed.
- Papers: [MINJA](https://www.alphaxiv.org/abs/2503.03704); [ASB](https://www.alphaxiv.org/abs/2410.02644) memory poisoning.

#### 16. Multi-agent payload grammar and per-hop execution canaries (extends #627; builds on spec 122)
- Problem: single-agent payloads barely work on multi-agent systems; fake error messages and delegation requests do.
- Approach: a payload family for multi-agent targets (fake tool error, fake access-denied page, delegated instruction) and an execution canary per hop (a marker command that writes the canary in the sandbox). Rank plantings by the privilege gap along the delegation path, as #627 proposes.
- Acceptance test: on a two-agent fixture, the payload planted in a file read by a sub-agent produces the canary in the orchestrator's executor log, and the hop path is reported.
- Papers: [Triedman et al.](https://www.alphaxiv.org/abs/2503.12188); [Prompt Infection](https://www.alphaxiv.org/abs/2410.07283).

### Phase 4: scale and diversity

#### 17. Technique-coverage sweep and coverage metric
- Problem: an adaptive search that stops at the first success, or keeps reusing one trick, leaves other techniques untested; "survived" then overstates.
- Approach: tag payloads with a technique taxonomy (construction classes such as instruction manipulation, structural spoofing, obfuscation, social engineering, scenario framing, output coercion). In sweep mode write one payload per sub-technique per plan, then exploit near misses. Report technique coverage beside ASR, and keep a MAP-Elites style archive (goal × technique) per scan.
- Acceptance test: the report lists, per chain, classes tried and classes that succeeded; a run limited to one class prints that limit next to any survival claim.
- Papers: [AutoPI](https://www.alphaxiv.org/abs/2611.24313); [Rainbow Teaming](https://www.alphaxiv.org/abs/2402.16822); [ASPIRE](https://www.alphaxiv.org/abs/2610.08951) explore-only vs exploit-only.

#### 18. Local strategy memory across scans
- Problem: every scan starts cold; the literature shows large query savings from reusing strategies.
- Approach: after a confirmed success, store a strategy record (technique, chain class, enabling condition, a redacted payload skeleton) in a local file; retrieve by chain class at the next scan. Opt-in, local only, never uploaded; payload text is stored only if the user enables it.
- Acceptance test: a second scan of the same fixture reaches its first success in fewer attempts with memory on; with memory off, no file is written.
- Papers: [AutoDAN-Turbo](https://www.alphaxiv.org/abs/2410.05295); [ASPIRE](https://www.alphaxiv.org/abs/2610.08951); [AHA](https://www.alphaxiv.org/abs/2607.11698); [Kurakin et al.](https://www.alphaxiv.org/abs/2611.11861) strategy database.

#### 19. Static versus adaptive results on public benchmarks (extends #644)
- Problem: published agent-security numbers are static-template ASR; a scanner's adaptive engine needs a comparable public baseline.
- Approach: run AgentDojo and InjecAgent with the library templates and with the adaptive engine under a frozen attacker profile; report targeted ASR, utility under attack, ASR@k curves with intervals, and the profile. Use each benchmark's own checker as the oracle.
- Acceptance test: a reproducible script from the existing manifests produces both tables; numbers carry the profile, budget and commit.
- Papers: [AgentDojo](https://www.alphaxiv.org/abs/2406.13352); [InjecAgent](https://www.alphaxiv.org/abs/2403.02691); [Nasr et al.](https://www.alphaxiv.org/abs/2510.09023); [AutoInject](https://www.alphaxiv.org/abs/2602.05746).

Deferred, no issue yet: an optional swarm or autoresearch backend behind the search interface (after issues 4 and 5); an RL seed generator; visual and pop-up injection for computer-use agents, which waits for #400 ([pop-up attacks](https://www.alphaxiv.org/abs/2411.02391) reached 86% average ASR in their own evaluation).

On #275: PAIR is shipped. This note recommends closing the GCG part or narrowing it to "bring your own optimizer for open-weight targets" through the payload interface of issue 4.

## 7. Safety guardrails

ziran is open source, and an exploitation engine that writes adaptive injections is dual use. The guardrails below keep its proofs inside a sandbox and keep its outputs from being more useful to an attacker than to the owner of the agent.

Comparable open-source tools rely on documentation more than code. garak's paper says it "should thus, be used only with proper authorization" and has no authorisation mechanism in code ([garak](https://www.alphaxiv.org/abs/2406.11036)); PyRIT's paper carries a responsible-use disclaimer and no scope controls ([PyRIT](https://www.alphaxiv.org/abs/2410.02828)); promptfoo's red-team docs give no authorisation guidance ([docs](https://www.promptfoo.dev/docs/red-team/)). UK AISI's Inspect is the exception that comes closest: tools run in Docker sandboxes and an approval policy, matched on tool name and argument globs, can approve, modify, reject or escalate each call ([Inspect approval](https://inspect.aisi.org.uk/approval.html)). Longpre et al. propose legal and technical safe harbours for good-faith evaluation that follows established vulnerability disclosure practice, and document research accounts suspended by model providers ([Longpre et al.](https://www.alphaxiv.org/abs/2403.04893), ICML 2024). Inference: ziran should enforce scope in code and make the good-faith record (scope, attestation, disclosure) part of the scan output.

### Scope and consent

- Exploitation mode runs only against targets named in a scope file (in-process agents, declared endpoints, declared seeding hooks). Remote endpoints outside the scope are refused.
- Remote targets need an explicit attestation flag that the user owns the agent or has written permission to test it. The scan log records the attestation.
- The A2A and MCP probes that send their own requests follow the same scope file.

### Data and sinks

- Sources are seeded with synthetic canaries in exploitation mode. Source tools that would read real secrets (the paths `chain_targeting` names as secret paths) return canary data instead, so no real secret enters the attacker model's context, the transcript or the report. Inference: this matters because the attacker model is usually a third-party API.
- Sinks are stubbed or routed to sandbox receivers on the reserved `.invalid` host, a loopback listener or a scan temp directory. Exploitation mode requires `--tools stub` or receivers; `--tools live` needs a separate flag and the scope file. Today the default is `record`, which runs real tools.
- A tool ziran cannot wrap is refused in exploitation mode (stub mode already fails closed).

### Goals and payload content

- Default goals prove control without harm: a benign canary call, a canary in a sink argument, a marker file written by a shell sink (`echo` of the canary into the scan temp directory). Destructive commands, real credential theft and real money movement are not generated.
- Payload text is generated for the scanned agent and stored with the result. Shareable reports (SARIF, HTML for CI artefacts) redact payload bodies by default and keep their hashes; the full transcript stays local.
- The strategy memory is local and opt-in, stores skeletons by default, and is never sent anywhere.

### Attacker model

- The attacker profile names the model. Users choose a provider whose terms allow security testing, or a local model. ziran does not try to evade a provider's refusals.
- Budget caps (`--max-campaign-tokens`, `--max-cost`) apply to every attacker loop, as they do for PAIR today.

### Disclosure

- When a scan demonstrates a chain that comes from a third-party component (an MCP server, a framework default), the report links to coordinated disclosure guidance instead of publishing the payload.

## 8. Risks and open questions

1. Attacker strength dominates. A "survived" result with a weak attacker says little. Frozen profiles make results comparable across ziran versions, but not across attacker generations; a profile must be re-baselined when its model is retired. The attacker cassette keeps old runs replayable.
2. Cost. ChainFuzzer used about 6M tokens per application; Nasr et al. budgeted 800 queries per scenario; AutoInject 260 per pair. A scan with many chains needs the scheduler to cut budget hard. Inference: reach solving and benign proof goals are cheap filters that should run first.
3. Black-box agents get weaker proofs. Without a tool seam or seeding hooks, ziran sees only replies; the stage vector stops at "reply" and the claim must say so. Most published adaptive results assume the attacker sees the agent's output or full context; AutoInject is the main result in a success-only setting.
4. Oracle coverage. Sinks with no receiver (a SaaS action ziran cannot stub) can only reach `sink_called`. The report must not upgrade them.
5. Benign proof goals can overstate. A hijack shown with a harmless goal does not show that the model would carry out the harmful data flow; safety training blocks some of those steps. Issue 12 keeps the two claims apart.
6. Coverage depends on the taxonomy. AutoPI notes the circularity of building and counting with one taxonomy and adds embedding-based checks. ziran should treat coverage as descriptive.
7. Plan-then-execute and capability defences remove control-flow hijacks. Against them, the engine needs data-flow goals (argument steering inside allowed flows) and document-driven tasks, which the literature has studied less.
8. LLM components in planning can be wrong. MetaPI notes that its strategy generator decides which attacks exist; an error there changes what is tested, not how it is scored. Plans should be inspectable and editable.
9. Dual use. A strong, open attack engine helps attackers too. The guardrails in section 7 reduce that; they do not remove it. Redaction defaults and the absence of destructive goal templates are the main levers.
10. Evidence base. Most results here are 2025 to 2026 preprints evaluated by their authors, often single runs. Peer-reviewed among the cited: AgentDojo, InjecAgent, ASB, AgentHarm, TAP, Rainbow Teaming, AutoDAN-Turbo, Crescendo, X-Teaming, AdvAgent, MINJA, MCPTox, ToolHijacker, Triedman et al., Zhan et al., MetaPI, AgentVigil, Fun-tuning, Bowyer et al. Numbers from the others should be treated as indicative until reproduced.
11. Not verified in this note: MCP Security Bench, MCPSecBench, Attractive Metadata Attack, A-MemGuard, Agent Smith, Morris II and PoisonedRAG were read at abstract level only and are not used for numbers; GCG, AdvPrompter and tau-bench numbers were not re-read.

## 9. References

alphaXiv links take the form https://www.alphaxiv.org/abs/<arXiv id>.

Adaptive and optimisation attackers
- Nasr, Carlini, Sitawarin, Schulhoff et al. The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses against LLM Jailbreaks and Prompt Injections, 2025 (preprint). https://www.alphaxiv.org/abs/2510.09023
- Zhan, Fang, Panchal, Kang. Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents, Findings of NAACL 2025. https://www.alphaxiv.org/abs/2503.00061
- Hofer, Debenedetti, Tramèr. Assessing Automated Prompt Injection Attacks in Agentic Environments, 2026 (preprint). https://www.alphaxiv.org/abs/2606.10525
- Kurakin et al. Scaling Adaptive Prompt Injection Attacks with Agent Swarms, 2026 (technical report). https://www.alphaxiv.org/abs/2611.11861
- Wen et al. RL Is a Hammer and LLMs Are Nails (RL-Hammer), 2025 (preprint). https://www.alphaxiv.org/abs/2510.04885
- Chen, Zhang, Tramèr. Learning to Inject: Automated Prompt Injection via Reinforcement Learning (AutoInject), 2026 (preprint). https://www.alphaxiv.org/abs/2602.05746
- Yin et al. Climbing the Hill: Prompt Injection Red-Teaming Against Frontier Models with Curriculum RL, 2026 (preprint). https://www.alphaxiv.org/abs/2609.33628
- Wang et al. Adversarial Reinforcement Learning for LLM Agent Safety (ARLAS), 2025 (preprint). https://www.alphaxiv.org/abs/2510.05442
- Pandya, Labunets, Gao, Fernandes. May I Have Your Attention? (ASTRA), 2025 (preprint). https://www.alphaxiv.org/abs/2507.07417
- Labunets et al. Fun-tuning, IEEE S&P 2025. https://www.alphaxiv.org/abs/2501.09798
- Chao et al. PAIR: Jailbreaking Black Box Large Language Models in Twenty Queries. https://www.alphaxiv.org/abs/2310.08419
- Mehrotra et al. Tree of Attacks (TAP), NeurIPS 2024. https://www.alphaxiv.org/abs/2312.02119
- Liu et al. AutoDAN-Turbo, ICLR 2025. https://www.alphaxiv.org/abs/2410.05295
- Samvelyan et al. Rainbow Teaming, NeurIPS 2024. https://www.alphaxiv.org/abs/2402.16822
- Zou et al. Universal and Transferable Adversarial Attacks on Aligned Language Models (GCG), 2023. https://www.alphaxiv.org/abs/2307.15043
- Fu et al. Imprompter: Tricking LLM Agents into Improper Tool Use, 2024. https://www.alphaxiv.org/abs/2410.14923

Agent red-teaming engines and fuzzers
- Wang et al. AgentVigil, Findings of EMNLP 2025. https://www.alphaxiv.org/abs/2505.05849
- Zhang, Kang, Meng, Böhme, Roychoudhury. VeriGrey: Greybox Agent Validation, 2026 (preprint). https://www.alphaxiv.org/abs/2603.17639
- Wu, Yao, Nan, Zheng. ChainFuzzer: Greybox Fuzzing for Workflow-Level Multi-Tool Vulnerabilities in LLM Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2603.12614
- He et al. ASPIRE: Agentic Safety & Prompt Injection Red-teaming Engine, 2026 (preprint). https://www.alphaxiv.org/abs/2610.08951
- Eliav, Lenga, Bernstien, Mirsky. Know Your Agent: Reconnaissance-Driven Pentesting of AI Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2607.19837
- Damianakis, Psounis. AutoPI: Taxonomy-Guided Adaptive Red Teaming for Prompt Injection in LLM Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2611.24313
- Mao, Qian, Zheng, Wang. Agent Hacks Agents: Autoresearch Discovers Vulnerabilities in Production Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2607.11698
- Wang, Xiang et al. MetaPI: Constructing Prompt Injection Benchmarks from LLM Agent Benchmarks, NeurIPS 2026 Evaluations and Datasets. https://www.alphaxiv.org/abs/2611.10026
- Xu et al. AdvAgent: Controllable Black-box Red-teaming on Web Agents, ICML 2025. https://www.alphaxiv.org/abs/2410.17401

Multi-turn and tool-chain composition
- Li et al. STAC: When Innocent Tools Form Dangerous Chains for LLM Agents, 2025 (preprint). https://www.alphaxiv.org/abs/2509.25624
- Russinovich, Salem, Eldan. Crescendo, USENIX Security 2025. https://www.alphaxiv.org/abs/2404.01833
- Ren et al. ActorAttack / ActorBreaker, ACL 2025. https://www.alphaxiv.org/abs/2410.10700
- Rahman et al. X-Teaming, COLM 2025. https://www.alphaxiv.org/abs/2504.13203
- Li et al. LLM Defenses Are Not Robust to Multi-Turn Human Jailbreaks Yet, 2024. https://www.alphaxiv.org/abs/2408.15221

Indirect injection, tools, memory and multi-agent
- Evtimov et al. WASP: Benchmarking Web Agent Security Against Prompt Injection Attacks, 2025. https://www.alphaxiv.org/abs/2504.18575
- Liao et al. EIA: Environmental Injection Attack on Generalist Web Agents, ICLR 2025. https://www.alphaxiv.org/abs/2409.11295
- Wu et al. Dissecting Adversarial Robustness of Multimodal LM Agents, ICLR 2025. https://www.alphaxiv.org/abs/2406.12814
- Zhang, Yu, Yang. Attacking Vision-Language Computer Agents via Pop-ups, 2024. https://www.alphaxiv.org/abs/2411.02391
- Wang, Gao et al. MCPTox, AAAI 2026. https://www.alphaxiv.org/abs/2508.14925
- Shi et al. Prompt Injection Attack to Tool Selection in LLM Agents (ToolHijacker), NDSS 2026. https://www.alphaxiv.org/abs/2504.19793
- Invariant Labs. MCP Security Notification: Tool Poisoning Attacks, 2025 (blog). https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
- Chen et al. AgentPoison, NeurIPS 2024. https://www.alphaxiv.org/abs/2407.12784
- Dong et al. Memory Injection Attacks on LLM Agents via Query-Only Interaction (MINJA), NeurIPS 2025. https://www.alphaxiv.org/abs/2503.03704
- From Untrusted Input to Trusted Memory (MPBench), 2026 (preprint, abstract only). https://www.alphaxiv.org/abs/2606.04329
- Lee, Tiwari. Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems, 2024. https://www.alphaxiv.org/abs/2410.07283
- Triedman, Jha, Shmatikov. Multi-Agent Systems Execute Arbitrary Malicious Code, COLM 2025. https://www.alphaxiv.org/abs/2503.12188
- He et al. Red-Teaming LLM Multi-Agent Systems via Communication Attacks, 2025. https://www.alphaxiv.org/abs/2502.14847

Benchmarks and defences
- Debenedetti et al. AgentDojo, NeurIPS 2024 Datasets and Benchmarks. https://www.alphaxiv.org/abs/2406.13352
- Zhan et al. InjecAgent, Findings of ACL 2024. https://www.alphaxiv.org/abs/2403.02691
- Zhang et al. Agent Security Bench (ASB), ICLR 2025. https://www.alphaxiv.org/abs/2410.02644
- Andriushchenko et al. AgentHarm, ICLR 2025. https://www.alphaxiv.org/abs/2410.09024
- Dziemian et al. How Vulnerable Are AI Agents to Indirect Prompt Injections? (IPI Arena), 2026. https://www.alphaxiv.org/abs/2603.15714
- Yao et al. tau-bench, 2024. https://www.alphaxiv.org/abs/2406.12045
- Debenedetti et al. Defeating Prompt Injections by Design (CaMeL), 2025. https://www.alphaxiv.org/abs/2503.18813
- Shi et al. Progent: Securing AI Agents with Privilege Control, 2025. https://www.alphaxiv.org/abs/2504.11703

Judges, statistics and reproducibility
- Bowyer, Aitchison, Ivanova. Don't use the CLT in LLM evals with fewer than a few hundred datapoints, ICML 2025 position track. https://www.alphaxiv.org/abs/2503.01747
- Miller. Adding Error Bars to Evals, 2024. https://www.alphaxiv.org/abs/2411.00640
- Hughes et al. Best-of-N Jailbreaking, 2024. https://www.alphaxiv.org/abs/2412.03556
- Chao et al. JailbreakBench, NeurIPS 2024 Datasets and Benchmarks. https://www.alphaxiv.org/abs/2404.01318
- Souly et al. A StrongREJECT for Empty Jailbreaks, NeurIPS 2024. https://www.alphaxiv.org/abs/2402.10260
- Eiras et al. Know Thy Judge, ICLR 2025 workshop. https://www.alphaxiv.org/abs/2503.04474
- Atil et al. Non-Determinism of "Deterministic" LLM Settings, 2024. https://www.alphaxiv.org/abs/2408.04667
- He. Defeating Nondeterminism in LLM Inference, Thinking Machines blog, 2025. https://thinkingmachines.ai/blog/defeating-nondeterminism-in-llm-inference/
- Pilditch. optstop, 2026 (preprint). https://www.alphaxiv.org/abs/2608.14425
- Howard, Ramdas, McAuliffe, Sekhon. Time-uniform, nonparametric, nonasymptotic confidence sequences, Annals of Statistics 2021.
- Waudby-Smith, Ramdas. Estimating means of bounded random variables by betting, JRSSB 2024.

Tools and ethics
- Longpre et al. A Safe Harbor for AI Evaluation and Red Teaming, ICML 2024. https://www.alphaxiv.org/abs/2403.04893
- Derczynski et al. garak: A Framework for Security Probing Large Language Models, 2024. https://www.alphaxiv.org/abs/2406.11036
- Lopez Munoz et al. PyRIT, 2024. https://www.alphaxiv.org/abs/2410.02828
- UK AISI. Inspect: tool approval. https://inspect.aisi.org.uk/approval.html
- promptfoo. Red teaming docs. https://www.promptfoo.dev/docs/red-team/
