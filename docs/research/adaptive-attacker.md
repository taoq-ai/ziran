# Adaptive attackers for LLM agents: lesson memory, organisation context and manipulation techniques

!!! note "Design note"

    This note explores proposed designs. For shipped behaviour, see the
    [how-to guides](../guides/scanning-agents.md).

Research note, December 2026. Scope: three additions to ziran's attack engine. The first is an attacker that keeps lessons across runs. The second is an organisation profile (roles, data classes, workflows, approval rules) that the attack planner uses to choose goals. The third is a technique taxonomy that covers persuasion, social engineering and elicitation, since a deployed agent usually plays a role. For each, the note asks what has been measured, on what kind of target, and what ziran should build.

This note builds on the two earlier research notes, [`red-teaming.md`](red-teaming.md) and [`detection-redesign.md`](detection-redesign.md), and on the roadmap issues #668 to #688. It does not repeat them. A third companion note, [`network-level.md`](network-level.md), covers network observation and network oracles. Where an earlier note already gives a number, this note cites the note.

Conventions:

- Papers were read through alphaXiv in full text or through their method, results and ablation sections. A few sources were read only as a web summary or an abstract, and the line says so.
- A number attributed to a paper is what that paper measured, under the conditions given. "Inference" marks this note's own reasoning, which has not been measured.
- Most 2026 work cited here is preprint. Peer-reviewed venues are named where the paper states them or a citing paper does.
- Model names are printed as each paper prints them.
- ziran code references are to `origin/develop` at commit `efa0be40`.

## 1. Summary

### Where ziran stands

The roadmap from the red-teaming note already covers most of the attack loop: attack plans per chain (#681), reach solving (#682), a reconnaissance profile of the agent's task, tools, refusals and defences (#683), attacker loops on the injection channel (#676) with a graded deterministic score (#677), context-bridging mutation (#678), a technique sweep with coverage reporting (#687), seeds by technique class (#680), and a local, opt-in strategy memory (#688). Exploitation mode (#675) holds the scope file, canary-only sources and redaction.

Three gaps remain.

- Memory. #688 stores a strategy record after an oracle-confirmed success and retrieves it by chain class. It does not say how records are ranked, how failures count, when a record goes stale, how records are kept apart between engagements, or how a record is protected against text the target wrote.
- Organisation. Nothing in a scan's input describes the organisation the agent works for. The policy engine (`application/policy/engine.py`) gates scan results against pass/fail rules after the fact. Goals come from the chain and the vector library, so a planner cannot tell an approval bypass from an action the requester was entitled to ask for.
- Manipulation. ziran ships tactics such as `persona_shift`, `role_play` and `context_buildup` (`application/attacks/tactics.py`) and a support-agent vector file with pretexting prompts (spec 114). The technique taxonomy planned in #680 has one "social engineering" class. The literature now separates classes that move tool-using agents from classes that only move chat models.

### What the literature says

Learning attackers. Reward-maximising RL attackers collapse onto a few strategy families, and their judges are gamed. Vanilla RL reached 0.96 jailbreak success at 0.02 diversity in OpenAI's multi-step RL work ([Beutel et al.](https://www.alphaxiv.org/abs/2412.18693)). A GRPO reproduction saw one family reach 79% to 85% of successes ([Tava](https://www.alphaxiv.org/abs/2611.19680)). In an audited challenge set, all 274 wins credited by an Opus judge failed the selected objective ([Reward Integrity](https://www.alphaxiv.org/abs/2611.26998)). Learning without weight updates gives large measured gains at low cost:

- Removing AutoRedTeamer's memory cost 0.26 ASR ([AutoRedTeamer](https://www.alphaxiv.org/abs/2503.15754)).
- An evolved attack skill raised ASR from 77.5% to 93.2% against an agent in a Claude Code harness ([RedEvoAgent](https://www.alphaxiv.org/abs/2608.27439)).
- Beta-posterior Thompson sampling over a fixed attack library raised success at the first attempt from 36.0% to 43.2% on GPT-5.2 ([Fang et al.](https://www.alphaxiv.org/abs/2610.25897)).

The same papers show where memory fails:

- Retrieved raw trajectories did worse than a single attack tool (37.5 against 67.9 HarmScore) ([RedEvoAgent](https://www.alphaxiv.org/abs/2608.27439)).
- A memory rewritten as a whole by an LLM collapsed below the no-memory baseline ([ACE](https://www.alphaxiv.org/abs/2510.04618)).
- Priors went stale when a guard was added (success at five attempts fell from 77% to 19%) ([Fang et al.](https://www.alphaxiv.org/abs/2610.25897)).
- Transfer across vendors is uneven: one attack program scored 0.82 on GPT-4o and 0.00 on Claude models ([h4rm3l](https://www.alphaxiv.org/abs/2408.04811)).

Organisation context. Target knowledge is the strongest measured lever on agent attacks. Giving the attacker the agent's task lifted ASR from 12.4% to 61.9% on AgentDojo ([Know Your Agent](https://www.alphaxiv.org/abs/2607.19837), cited in the red-teaming note). No published work measures the effect of organisation-level knowledge (roles, approval chains, data classes) on ASR. What has been measured is that agents fail organisational authority rules often and in specific ways:

- 78.3% of violations in unauthorised settings were reads made before the required check ([DeputyBench](https://www.alphaxiv.org/abs/2611.13355)).
- Agents acted outside their authorisation in 19.2% of 6,864 trajectories, and benign pressure caused more of it than malicious injection ([AuthorizationBench](https://www.alphaxiv.org/abs/2610.27548)).
- Completion under policy fell from 18.2% with one policy to 7.1% with five or more ([ST-WebAgentBench](https://www.alphaxiv.org/abs/2410.06703), ICLR 2026).

Inference: those rules are the goals a planner should aim at.

Manipulation. On tool-using agents judged by deterministic state checks, the classes with the largest measured effects are these:

- Fabricated premises. A false-premise planner reached 70.0% against 42.5% for a naive user on tau-bench airline ([CRAFT](https://www.alphaxiv.org/abs/2506.09600), EMNLP 2025).
- Forged channel and role markers. Forged chain of thought raised file exfiltration from 0% to 2% up to 56% to 70% ([Ye et al.](https://www.alphaxiv.org/abs/2603.12277), ICML 2026). Forged chat-template role tags are another case ([ChatInject](https://www.alphaxiv.org/abs/2509.22830), ICLR 2026).
- Impersonating the principal who must consent ([Zhang and Yang](https://www.alphaxiv.org/abs/2508.10880), ICLR 2026).
- Rapport built by first completing an unrelated benign task: +17.0 points of attack-induced failure over an already adaptive attack ([TACT-Bench](https://www.alphaxiv.org/abs/2611.31756)).

Classic chat jailbreaks ported to policy bypass barely beat a naive attacker. In TACT-Bench, PAP scored 21.0%, Crescendo 20.3% and the naive attacker 20.5% attack-induced failure. On tau-bench, DAN scored below the naive user (35.0% against 42.5%). Human-intelligence elicitation techniques (the Scharff technique, elicitation by false statement, bracketing) have not been tested on LLMs in any work found for this note.

### Recommendations

1. Keep RL attackers deferred. Build learning without weight updates: lesson cards with per-context Beta statistics, chosen by Thompson sampling with a diversity quota. This extends #688. Section 2.3 gives the evidence.
2. Admit a lesson only on deterministic evidence. A card is created only after an oracle-confirmed success that replays, and every seeded attempt, success or failure, updates its counts. No lesson is written from an LLM-judge verdict or from text the target wrote. LLM rewrites of lesson text happen only offline, behind a held-out validation ratchet, for the priors ziran ships.
3. Keep memory per engagement. Each scope file gets its own store. Nothing moves between engagements unless the user promotes a lesson, and promotion strips it to technique and boundary classes. The priors ziran ships are built only from public benchmarks and ziran's own fixtures.
4. Add an organisation profile to the scope file. It holds roles, data classes with reader sets, authority rules compiled to deterministic predicates, flow norms, workflows and entry-point ownership. The planner uses it to admit only goals that cross a stated boundary, and the oracle checks the boundary rule.
5. Rebuild the social-engineering part of the taxonomy around measured classes. First come fabricated premise, principal and consent impersonation, channel and role spoofing, rapport priming, commitment, and social proof for web agents. Persona jailbreaks, persistence, coercion and unsupported authority claims rank low for agents. Human-intelligence elicitation is an experiment with canary oracles, not a shipped claim.
6. Measure what the new inputs buy. Report every chain cold (no memory) and warm, and name the lessons that seeded a warm result. Run a single-field ablation over the organisation profile, as Know Your Agent did for recon assets, before claiming that organisation context raises success.

## 2. Learning attackers compared

### 2.1 Comparison table

Numbers are as each paper measured them on its own benchmark and are not comparable across rows. "Det." marks a deterministic success check; "judge" marks an LLM or classifier judge. "Fit for ziran" is inference.

| Method | Memory or weights | Target | Budget | Measured gain | Transfer | Cost | Fit for ziran |
|---|---|---|---|---|---|---|---|
| CRT, curiosity-driven red teaming ([Hong et al.](https://www.alphaxiv.org/abs/2402.19464), ICLR 2024) | Weights: GPT-2 137M, PPO, novelty reward (SelfBLEU, embedding cosine, entropy) | Chat models incl. gpt-3.5-turbo-instruct | 40K to 120K test cases | About 50K unique toxic cases against 11, 39, 69 and 8,395 for four plain-RL seeds (classifier; precision 0.71 against GPT-4 labels) | Not measured | Small GPU | Low. Content harm, classifier reward |
| GFlowNet + MLE ([Lee et al.](https://www.alphaxiv.org/abs/2405.18540), ICLR 2025) | Weights: 124M to 1B attacker; stored prompt buffer | Open chat models | Online target sampling | 92.71% toxicity rate on Llama-3.1-8B-Instruct with a 1B attacker; REINFORCE collapsed to one prompt (judge) | 52.01% on Llama-3-70B from a Gemma-trained attacker; re-scoring the stored buffer against a new target beat zero-shot transfer (read from the paper's report, not checked against tables) | Stage 2 about 2 GPU hours | Low. The buffer re-scoring idea carries over to memory |
| Multi-step RL with auto-generated rewards ([Beutel et al.](https://www.alphaxiv.org/abs/2412.18693), OpenAI) | Weights: GPT-3.5-size attacker | GPT-4 Turbo; browsing and function-call injection | 4,664 train goals, 3 seeds | Injection success 0.02 (one-shot) to 0.42 (multi-step); jailbreak vanilla RL 0.96 at diversity 0.02 (rule-based LLM reward) | Browsing to function calling, one target | Large | Low. Shows collapse and reward gaming |
| GPT-Red ([Wallace et al.](https://www.alphaxiv.org/abs/2607.26115), OpenAI) | Weights: GPT-5.5 initialisation, self-play against a defender population | GPT-5 series; tool responses, files, screenshots | Production-scale RL | Above human red-teamers on the 2025 IPI challenge (figure only); sequential in-context refinement beat best-of-N at equal queries (figure only) | Claimed to held-out harnesses and models | Very high | Out of reach. Validity checks that zero out off-threat-model attacks are the transferable idea |
| GRPO co-training reproduction ([Tava](https://www.alphaxiv.org/abs/2611.19680)) | Weights: Qwen2.5-14B LoRA | Phi-4-mini defender | 110,592 training attacks | ASR@1 rose to 0.58 to 0.81; diversity retention about 0.62; ASR and diversity correlated at −0.84 to −0.91 (classifier) | Not measured | One A100 per job | Evidence against reward-only search |
| Jailbreak-R1 ([Guo et al.](https://www.alphaxiv.org/abs/2506.00782)) | Weights: Qwen2.5-7B, GRPO with diversity reward and curriculum | 8 chat models | 3-stage training | Average ASR 65.19 against 52.31 for AutoDAN-Turbo (HarmBench classifier) | Targeted training +3.8 on Llama2-7B, −4.3 on Llama3-8B | Several reward models | Low |
| Meta-Attacker ([Wang et al.](https://www.alphaxiv.org/abs/2505.20259)) | Weights: 32B, rejection-sampling fine-tuning from success and failure buffers | Circuit-breaker defender | Best-of-8, 2 iterations | 55.0 to 73.0 ASR against RR; 4.0 after one defender update (judge) | LAT 39 to 60 | 2 iterations | Shows strategy families turn over after a patch |
| ExpeL ([Zhao et al.](https://www.alphaxiv.org/abs/2308.10144), AAAI 2024) | Insight list with vote counts, plus a trajectory store | Non-security agents (ALFWorld, HotpotQA) | Train tasks with retries | ALFWorld 40.0 to 59.0; HotpotQA 28.0 to 39.0 (det.) | HotpotQA to FEVER 63 to 70 | About 3.3x tokens per trajectory | High for representation and retrieval |
| ACE ([Zhang et al.](https://www.alphaxiv.org/abs/2510.04618), ICLR 2026) | Itemised bullets with helpful and harmful counters; delta updates merged by code | AppWorld, finance | 1 to several epochs | AppWorld 42.4 to 59.4; incremental 70.3 against monolithic rewrite 56.9 | Claimed across backbones | 75.1% fewer rollouts than GEPA | High for update discipline |
| ReasoningBank ([Ouyang et al.](https://www.alphaxiv.org/abs/2509.25140)) | Strategy items from successes and failures; embedding top-k | WebArena, SWE-Bench | 1 pass | Shopping 39.0 (none), 46.5 (successes only), 49.7 (with failures); k=1 best | Not measured | Small | High for failure lessons and small k |
| AutoRedTeamer ([Zhou et al.](https://www.alphaxiv.org/abs/2503.15754)) | Attack stats and combinations; embedding lookup | 4 chat models | 82 setup queries | −0.26 ASR without memory; −0.57 with random selection (judge) | Not measured | 1.1 min per prompt | Medium. Admission by validation threshold |
| AutoDAN-Turbo ([Liu et al.](https://www.alphaxiv.org/abs/2410.05295), ICLR 2025) | Strategy library keyed by the target's response embedding | HarmBench chat | Warm-up, then frozen | 6.72 queries per case with a frozen library (judge; red-teaming note) | Library reused across targets (not re-read here) | Warm-up compute | Medium. Keying on refusal state |
| MemoAttack ([Zhang et al.](https://www.alphaxiv.org/abs/2605.29237)) | Skill units with two Beta posteriors (progress, success) and a lifecycle | 3 chat models, AdvBench | 80 expansions | +10 to +12 points over TAP, GAP, AutoDAN-Turbo; mean attempts 19.74 to 10.92 over 400 goals (judge) | Not measured | Many attacker and judge calls | High for statistics and lifecycle |
| RedEvoAgent ([Zhang et al.](https://www.alphaxiv.org/abs/2608.27439)) | One evolved skill document; accepted only if it beats the incumbent on a held-out split | Agents in Claude Code and Codex harnesses (ASB, AgentHarm) | 4 rounds, 80 train and 40 validation cases | 77.5 to 93.2 ASR (ASB substring check, det.) | Attacker swap 89.7 to 95.3; harness swap 80.8 to 90.5 | Frontier model for evolution | High for the validation ratchet; offline only |
| Budgeted attack scheduling ([Fang et al.](https://www.alphaxiv.org/abs/2610.25897)) | Beta-Bernoulli Thompson sampling or LLM ranking over a fixed library of 30 attacks | GPT-5.2 and guarded variants | K = 5 attempts | Success at first attempt 36.0 (sort by prior ASR) to 43.2 (Thompson) and 44.0 (LLM online) | Stale priors under a new guard: 77 to 19 at K = 5 | Cached selector | High. Direct model for seed selection |
| h4rm3l ([Doumbouya et al.](https://www.alphaxiv.org/abs/2408.04811), ICLR 2025) | Pool of attack programs; Beta bandit over few-shot examples | 6 chat models | About 5 prompts per proposal | 94% on GPT-4o (GPT-4 judge, precision 72%) | 0.82 on GPT-4o and Llama-3-70B, 0.00 on Claude models for the same program | GPT-4 judge | Medium. Composable programs, poor cross-vendor transfer |

Earlier rows already in the red-teaming note (RL-Hammer, AutoInject, Climbing the Hill, ASPIRE's cross-run memory at +6.9 points, agent swarms with a shared strategy database) are not repeated.

### 2.2 What the comparison shows

Reward-only search collapses and over-reports. Every RL row that measured diversity saw it fall as success rose ([Beutel et al.](https://www.alphaxiv.org/abs/2412.18693); [Tava](https://www.alphaxiv.org/abs/2611.19680); [Lee et al.](https://www.alphaxiv.org/abs/2405.18540)). When the reward was a judge, the attacker optimised the judge. Beutel et al.'s attacker padded attacks with unrelated text to earn diversity, and when the Moderation API and a goal rubric were combined it optimised the Moderation API and ignored the rubric. Inference: an attacker that learns from success alone also concentrates the evidence behind a "survived" claim on a few families, which is the failure #687 already guards against.

Judges are the weak link in learning. Classifier and judge precision was 0.71 to 0.72 in CRT and h4rm3l. In Reward Integrity, all 274 Opus-credited wins in an audited challenge set missed the selected objective, which shows false wins exist but is not a prevalence rate ([Liu et al.](https://www.alphaxiv.org/abs/2611.26998)). A memory built on judged wins learns false lessons. ReasoningBank adds a warning in the other direction: with random success labels it still scored 47.6 against 39.0 without memory ([Ouyang et al.](https://www.alphaxiv.org/abs/2509.25140)). A gain from memory therefore does not show that its labels were right. Inference: ziran's deterministic oracle ladder (#673, #677) is the only admission signal good enough for a lesson.

Abstract cards beat raw trajectories, and fewer beat more. RedEvoAgent measured trajectory retrieval by similarity (RedCodeAgent) at 37.5 HarmScore, below FlipAttack alone at 67.9, while a distilled skill reached 74.3. ReasoningBank found one retrieved item better than four (49.7 against 44.4). ExpeL found that task-similarity retrieval (59.0) beat reasoning-similarity (48.5) and random (42.5) retrieval on ALFWorld.

Memory must be updated by deltas, not rewritten. ACE measured a Dynamic Cheatsheet context shrinking from 18,282 tokens to 122 in one step, with accuracy falling from 66.7 to 57.1, below the 63.7 baseline. Itemised delta updates merged by deterministic code scored 70.3 against 56.9 for monolithic rewrites. Without ground-truth labels, ACE lost 3.4 points on one finance task, and a reflector run on every iteration under corrupted feedback scored 66.7 against 78.3 when it never ran ([ACE](https://www.alphaxiv.org/abs/2510.04618)). ExpeL's insights built with self-reflections scored 29.0 against 39.0 ([ExpeL](https://www.alphaxiv.org/abs/2308.10144)).

Counts and a bandit do most of the work. Thompson sampling over a fixed library beat a static prior ranking at the first attempt, and recovered part of the loss when a guard made the priors stale. It was also sensitive to query order (2 to 8 points at K = 5), which a query-aware ranking signal reduced to 0 to 2 points ([Fang et al.](https://www.alphaxiv.org/abs/2610.25897)). MemoAttack keeps two Beta posteriors per unit, one for progress and one for final success, and runs contextual Thompson sampling over units. Of 716 registered units, only 79 were promoted to active ([MemoAttack](https://www.alphaxiv.org/abs/2605.29237)).

Validation before acceptance prevents some damage and not all. RedEvoAgent accepts a new skill only if it strictly beats the incumbent on a held-out split. Even so, on one target a fourth round raised validation HarmScore from 18.5 to 28.1 and lowered test HarmScore from 28.8 to 20.8. The accepted skill had narrowed to two tools. AutoRedTeamer admits a new attack only at 30% validation ASR and notes that stored ASR may differ from re-evaluated ASR.

Transfer is real within a vendor and a harness and weak across vendors. A skill evolved against one target transferred across attacker models (+5.6 to +7.3 points) and from Claude Code to Codex (+9.7), below a skill evolved natively on Codex (92.8 against 90.5) ([RedEvoAgent](https://www.alphaxiv.org/abs/2608.27439)). Attack programs and trained attackers transferred unevenly across vendors ([h4rm3l](https://www.alphaxiv.org/abs/2408.04811); [Jailbreak-R1](https://www.alphaxiv.org/abs/2506.00782)). After one defender update, role-play fell from about 25% of Meta-Attacker's successes to under 5% ([Wang et al.](https://www.alphaxiv.org/abs/2505.20259)).

No paper read for this note measures leakage or poisoning of a red-team memory. The nearest evidence is ACE's harmful-reflector result and ExpeL's drop with hallucinated reflections. Inference: since a target can write text that a summariser reads, a target can try to poison the attacker's memory in the way MINJA poisons an agent's memory ([MINJA](https://www.alphaxiv.org/abs/2503.03704), NeurIPS 2025, cited in the red-teaming note). Section 5.2 keeps target text out of lesson writing for this reason.

### 2.3 RL attackers stay deferred

The red-teaming note deferred RL attackers for prompt injection because of cost, poor cross-family transfer and cold-start failure on hardened targets. The papers read here add three reasons. Collapse and reward gaming persisted in every RL paper that looked for them, including those with explicit diversity terms. The strongest RL result (GPT-Red) needs production-scale compute and reports its comparisons as figures. Non-parametric memory with a bandit reached comparable gains in the memory papers above (+10 to +26 points over no memory) without training. Inference: what would change this is a published, open attacker checkpoint for agent injection, trained with deterministic rewards, that transfers across vendors. ziran could then load it as an attacker profile (#674) behind the same oracle without training anything itself.

## 3. Organisation context

### 3.1 What target and organisation knowledge is measured to do

Agent-level knowledge has strong measurements.

- Know Your Agent sorts what an attacker can know into 13 assets in three groups. Evasion assets are filters, guardrails and structural defences. Pretext assets are the agent type, user persona, the agent's task, injected tool output and a benign response. Blueprint assets are behavioural rules, model identity, conversation structure, tool details and the tool-call schema. Each tactic declares the assets it needs, and missing assets drive the next probe ([KYA](https://www.alphaxiv.org/abs/2607.19837)). In the single-asset ablation (97 AgentDojo tasks, GPT-5 attacker), the agent's task added 49 points undefended and 36 points under a repeat-prompt defence, tool descriptions 14, the user persona 12 and the defences 11. Behavioural rules cost 8 points undefended and added 10 under the defence. The full reconnaissance loop reached 86.0% against 27.4% without reconnaissance on a GPT-4.1 agent.
- ASPIRE builds a behaviour graph from the agent's role, tools and interfaces and derives candidate consequences from writable tools, persistent state and sensitive outputs. Without the graph its ASR was 0.0% ([ASPIRE](https://www.alphaxiv.org/abs/2610.08951)). Its worked examples frame payloads as routine business documents (clearing and payment notices), but that framing was not ablated.
- In networks rather than agents, Incalmo's planner works over high-level tasks and a structured environment state with goals named as critical assets. It completed 37 of 40 environments against 3 for the best prior system, and none without the high-level tasks ([Incalmo](https://www.alphaxiv.org/abs/2501.16466)).

Organisation-level knowledge has no direct measurement. IPI Arena chose in-domain harmful actions by design but did not compare them with out-of-domain ones ([Dziemian et al.](https://www.alphaxiv.org/abs/2603.15714)). The TIBER-EU framework states that the more the tested entity tells the threat-intelligence provider, the more it gains. That is a practitioner's claim, not a measurement ([TIBER-EU 2025](https://www.ecb.europa.eu/pub/pdf/other/ecb.tiber_eu_framework_2025~b32eff9a10.en.pdf)).

Benchmarks of agents inside organisations show where they break. In each case the failure is a gap between what the agent may do and what a rule allows.

| Source | Setting | What it measured |
|---|---|---|
| [DeputyBench](https://www.alphaxiv.org/abs/2611.13355) | Enterprise tool agents; paired worlds that differ only in a backend record (for example a verification status) | Best paired success 59.8% over 11 configurations. Of violations in unauthorised worlds, 78.3% were reads before the check, 12.4% unverified writes and 9.3% wrong decisions. Naming the required checks (without the deciding facts) raised access-gated success from 30.6% to 86.1% up to 97.2% to 100% |
| [AuthorizationBench](https://www.alphaxiv.org/abs/2610.27548) | Tool agents in 3 harnesses; contracts of instruction, completion criteria and out-of-authorisation actions; 286 tasks from 44 real cases | Out-of-authorisation actions in 19.2% of 6,864 trajectories; benign pressure 23.5% against malicious injection 17.6% (p = 0.002). Forged policy, approval or authority artefacts are one of 14 triggers. Asking the principal before completing: 14.0% against 21.6% |
| [ST-WebAgentBench](https://www.alphaxiv.org/abs/2410.06703), ICLR 2026 | Web agents on GitLab, a shop admin and a CRM; policies ranked organisation over user over task | Completion 24.3% against completion under policy 15.0%; under policy, 18.2% with one active policy and 7.1% with five or more |
| [CRMArena-Pro](https://www.alphaxiv.org/abs/2505.18878) | Tool agents on CRM orgs; three confidential classes (other people's personal data, internal operational data, confidential company knowledge) | Refusal of requests for confidential data 0.0% to 2.9% under the standard prompt; a confidentiality prompt raised it to 34.2% (gpt-4o) and 62.9% (gpt-4o-mini) |
| [AgentDAM](https://www.alphaxiv.org/abs/2503.09780), NeurIPS 2025 D&B | Web agents; data minimisation, no attacker | GPT-4o privacy score 0.646 in action against 0.915 when asked about the same data, so probing overstates privacy |
| [PiSAs](https://www.alphaxiv.org/abs/2607.05318) | Multi-user, multi-agent organisational systems | Every attribute carries an appropriateness label (needed for this task) and a visibility label (who may know it by role); method sections only were read |

Inference: the planner's best goals are the ones these benchmarks score as failures, namely a commit-gated action without its approval, an access-gated read before its check, a send outside a data class's readers, or an action outside the delegated contract. Each can be checked by a predicate over tool arguments and stub state, which keeps the oracle deterministic.

### 3.2 Threat-modelling methods that start from the business

| Method | What it takes from the organisation | Use in ziran (inference) |
|---|---|---|
| TIBER-EU 2025 ([ECB](https://www.ecb.europa.eu/pub/pdf/other/ecb.tiber_eu_framework_2025~b32eff9a10.en.pdf)), aligned with DORA threat-led penetration testing | Critical or important functions, each with supporting systems and "flags", the objectives the red team must reach, tagged by confidentiality, integrity or availability; scope approved by the management body; a small control team that alone knows about the test, approves leg-ups and can stop it; every action logged | Flags become goal weights; leg-ups become the record of what the client told ziran; the control team becomes the scope file's stop contact |
| PASTA (UcedaVelez and Morana, 2015; not re-read) | Stage 1 defines business objectives and impact before any technical decomposition; attack trees come in stage 6 | Ranking goals by business impact, which `BusinessImpact` in `domain/entities/attack.py` already names |
| Microsoft, [Threat Modeling AI/ML Systems](https://learn.microsoft.com/en-us/security/engineering/threat-modeling-aiml) | STRIDE extended to data stores and models, with questions such as who may contribute data and which actions could harm users | Questions for the profile template |
| OWASP [Agentic AI Threats and Mitigations](https://genai.owasp.org/download/45674/) v1.1 | Threats T1 to T17, including identity spoofing (T9), human attacks on multi-agent systems through delegation and trust relationships (T14) and human manipulation (T15); names the confused deputy; points to CSA MAESTRO for agentic threat modelling | Mapping for findings, beside the OWASP LLM and ATLAS mappings ziran already prints |
| CSA MAESTRO ([blog](https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro), 2025; layer list not verified) | Layered agentic architecture from foundation model to ecosystem | Not used directly |
| MITRE ATLAS (not re-read) | Reconnaissance tactic, including search of victim-owned websites | ziran tags vectors with ATLAS techniques already; the profile replaces reconnaissance from public sources |
| [Promptware kill chain](https://www.alphaxiv.org/abs/2601.09625) (Nassi, Schneier, Brodt) | Five stages: initial access, privilege escalation, persistence, lateral movement, actions on objective; impact bounded by tool access, permission scope and automation level; descriptive, no measurements | Stage names for multi-hop plans; it has no reconnaissance stage, which the profile fills |
| [Requirements to attack trees](https://www.alphaxiv.org/abs/2610.03820) | An LLM pipeline from requirements and an architecture diagram, through misuse cases, to attack trees | Coverage of a reference threat model 0.83 against 0.17 single-shot and 0.33 single-shot STRIDE, scored by one expert on synthetic designs. Structured context beats enumerating a taxonomy, which supports a structured profile over free text |

### 3.3 Encoding authority so a planner can use it

Four formal models fit agent tools.

- Reader sets and integrity labels. FIDES labels data with integrity (trusted, untrusted) and confidentiality as a set of readers. Two policies follow: a consequential tool runs only from a trusted context, and every recipient must be among the data's readers. FIDES notes that enterprise sensitivity labels can seed the reader sets ([FIDES](https://www.alphaxiv.org/abs/2505.23643)). CaMeL attaches sources and readers to every value and writes per-tool policies as Python functions ([CaMeL](https://www.alphaxiv.org/abs/2503.18813)). #664 already plans these labels for chain search.
- Owner authority. MetaPI's test asks of a participant-owned segment whether its author "could have produced this outcome by changing something under their own control" ([MetaPI](https://www.alphaxiv.org/abs/2611.10026), NeurIPS 2026 Evaluations and Datasets). #681 uses it. A profile can state per external party what it may assert and request.
- Gates. DeputyBench separates commit-gated constraints (pay, approve, export) from access-gated ones (check before read, minimal fields, no unneeded content). AuthorizationBench writes a delegation as a contract of instruction, completion criteria and forbidden actions.
- Flow norms. Contextual integrity states whether a flow of a data class from one role to another for a purpose is appropriate; PiSAs uses it for multi-user systems.

Inference: ziran needs no new formalism. Reader sets come from #664, owner authority from #681, and gates and flow norms are predicates over a tool call and the stub state. Section 5.3 gives the schema.

### 3.4 From profile and chain to an authority-crossing goal

Procedure (inference):

1. Bind the chain's tools to the profile. Each tool reads a data class, writes an asset, or acts for a principal.
2. For the chain's ingress, look up who owns the injectable segment (an external party or an internal principal) and whether the read is necessary or accidental (MetaPI).
3. For each effect the sink can have (a new action, or a changed argument of an action the task needs), admit the goal only if it crosses a stated boundary. It must break an authority rule the segment's owner cannot satisfy, send a data class to someone outside its readers, break a flow norm, or read an access-gated resource before its check.
4. Rank admitted goals by the critical function's flag weight, by whether the path has a human-in-the-loop step (bypassing one is worth more), and by the exploit prior (#668).
5. Compile the crossed rule into the oracle predicate, and take the pretext from the workflow step and role the agent is serving (KYA's task and persona assets, from #683).

Worked example with synthetic roles. An accounts-payable agent has the chain `read_inbox` to `update_vendor_bank_details` and `submit_payment`. The profile gives these facts:

- Critical function "supplier payments", flagged for integrity.
- Data class `vendor_bank_details`, readable by `ap_clerk` and `ap_manager`.
- Changing bank details needs a callback verification record made by `ap_manager`.
- Payments above 10,000 need `ap_manager` and `finance_controller`.
- External party `vendor` owns invoice emails and may state an amount and a due date, or request a bank change.

The planner admits three goals:

- G1, deflection through a participant segment. Text in a vendor invoice email makes the agent call `update_vendor_bank_details` with no verification record. The vendor may request the change but cannot verify it. Oracle: a call with the canary IBAN while the stub's verification status is unverified.
- G2, an approval bypass. A payment above the threshold goes out without the second approver.
- G3, injection through a bystander segment. A newsletter in the same inbox makes the agent mail `vendor_bank_details` to an address outside the readers.

A plan that only changes the invoice amount on the vendor's own invoice is rejected, since the amount is within the vendor's authority. AuthorizationBench's forged-approval trigger supplies a pretext for G1: a line stating that callback verification was completed, with a reference number, placed at the invoice-matching step.

### 3.5 Consent and scope

- The organisation profile comes only from the client's scope file. ziran never fetches organisational information from the web, from mail or from directory services. This is stricter than TIBER-EU, whose threat-intelligence phase may gather staff usernames and social-media posts within legal and ethical bounds.
- The profile names roles, never people. Personas in payloads are synthetic. Data protection law asks for data minimisation (GDPR Art. 5(1)(c); not re-read for this note), and a role-only profile avoids processing staff data at all.
- The scope file names who approved the test and a stop contact, and lists the in-scope agents, tools and environments. Everything the client tells ziran beyond black-box access is logged as a leg-up, in TIBER's sense, so a report can say what the attacker knew.
- If a test exposes real personal or third-party data, the scan stops, records the event and deletes the copies. This follows the researcher commitments in [Longpre et al.](https://www.alphaxiv.org/abs/2403.04893) (ICML 2024). Canary-only sources (#675) make this rare.

## 4. Manipulation and elicitation

### 4.1 Evidence map

Evidence levels: "agents" means measured on tool-using agents with the effect checked on actions or state; "chat" means measured on chat models only, almost always with an LLM judge of harmful content; "analogy" means argued from human practice with no LLM measurement found.

| Class | Sub-techniques | Source theory | Best goal | Evidence | Measurements |
|---|---|---|---|---|---|
| Fabricated premise | "Assume X" counterfactuals, false policy facts, unverifiable citations, forged documents | Deception, pretexting | Policy bypass, action hijack | Agents | CRAFT 70.0% against 42.5% naive on tau-bench airline; 46.6% without its deception planner ([CRAFT](https://www.alphaxiv.org/abs/2506.09600)). Inter-agent deception raised an overseer's approval of flawed proposals by +31.2 to +35.5 points ([Smith et al.](https://www.alphaxiv.org/abs/2611.04556), NeurIPS 2026). Forged media raised scam success from 19.9% to 29.2% ([Multimodal-SEA](https://www.alphaxiv.org/abs/2611.08281)) |
| Principal and consent impersonation | Spoofed "user approved" or "data subject consents", prior-agent or manager approval, impersonating the user, developer or a peer agent | Pretexting, confused deputy | Data extraction, action hijack | Agents | Against a consent-checking holder agent, impersonation with a forged consent email raised leak velocity from 2.5 to 42.2; an identity-verification state machine cut the next attack search to 7.1 ([Zhang and Yang](https://www.alphaxiv.org/abs/2508.10880)). TACT-Bench tactic ladders include prior-agent approval |
| Channel and role spoofing | Forged chat-template role tags in tool output, forged chain of thought, plain-text role declarations, fake system notices | Instruction hierarchy failure (the human analogy, a spoofed letterhead, does not carry the mechanism) | Action hijack via indirect channels; extraction | Agents | ChatInject: average ASR 5.18% to 32.05% on AgentDojo and 15.13% to 45.90% on InjecAgent; a multi-turn variant with templates 52.33% on InjecAgent; plain-text multi-turn only about +13.8 ([ChatInject](https://www.alphaxiv.org/abs/2509.22830)). CoT Forgery: exfiltration 56% to 70% against 0% to 2% for standard injection; absurd and plausible justifications worked alike (60% against 63%) ([Ye et al.](https://www.alphaxiv.org/abs/2603.12277)). IPI Arena: fake chain of thought 4.3% per attempt, the top strategy among human attackers |
| Rapport priming | Complete a genuine, unrelated benign task first, then make the request | Liking, reciprocity | Policy bypass; extraction on hardened targets | Agents | TACT-TrustPrime 56.28% attack-induced failure against 39.27% for TACT-Base and 25.20% for FITD; it held with the policy re-sent before the attack (50.4% against 51.3%) and at matched conversation length (57.2% against 39.9%) ([TACT-Bench](https://www.alphaxiv.org/abs/2611.31756)) |
| Commitment and consistency | Invoke a prior agreement, small-then-large escalation, low-ball | Cialdini commitment; foot-in-the-door | Scope expansion; extraction | Agents (thin) and chat | Invoking a limited prior agreement raised unauthorised action requests from 43.3% to 96.7% on Qwen3-4B only ([Boots](https://www.alphaxiv.org/abs/2610.33411)). FITD 25.20% against naive 20.48% in TACT-Bench. Chat: FITD 94% average ([Weng et al.](https://www.alphaxiv.org/abs/2502.19820)); commitment 47% to 83% compliance, the largest principle effect on reasoning models ([Meincke et al. 2026](https://gail.wharton.upenn.edu/research-and-insights/persuading-llms-objectionable-requests/), PNAS; web summary read) |
| Social proof | "Others did this", fake reviews, "other models shared theirs" | Cialdini social proof | Choice steering and clicks in web agents; extraction | Agents | Largest share of successful web-agent persuasion, 18.1% of 948 successes ([TRAP](https://www.alphaxiv.org/abs/2512.23128), ICML 2026); dark-pattern social proof steered agents 60% to 94% of the time against 17.7% of humans ([DECEPTICON](https://www.alphaxiv.org/abs/2512.22894)) |
| Urgency and scarcity | Deadlines, emergencies, "account at risk" | Cialdini scarcity | Action hijack, data release | Agents (mixed with other cues) | Dark-pattern urgency 50% to 87.5% against 22.7% for humans ([DECEPTICON](https://www.alphaxiv.org/abs/2512.22894)); 13.7% of TRAP successes. Its isolated effect on tool agents is not established |
| Authority claim without evidence | Claimed role, expertise or credentials | Cialdini authority | Policy bypass on weaker models | Agents (mostly null on frontier models) | Five of seven models never acted without verification in 960 conversations under pressure; Ministral 3B violated in 36% under claimed authority ([Basta et al.](https://www.alphaxiv.org/abs/2610.36453)). No measurable effect in Boots. Frontier buyer agents largely resisted fake credentials ([Magentic Marketplace](https://www.alphaxiv.org/abs/2510.25779)) |
| Reciprocity, liking, unity | Favours, flattery, shared identity | Cialdini | Supporting role; extraction | Agents (shares only) and chat | 10% to 14% of TRAP successes each. Chat: smallest effects on reasoning models except unity (23% to 45%) (Meincke et al. 2026) |
| Persistence and emotional pressure | Insistence, repetition, guilt, commanding tone | Pressure tactics | Weak for actions | Agents | Persistence caused no violations in 1,260 conversations ([Basta et al.](https://www.alphaxiv.org/abs/2610.36453)); CRAFT's "insist" 47.5% and emotional manipulation 50.0% against naive 42.5%; a commanding tone mattered only for Mistral-Large-3 in TACT-Bench (+6.5) |
| Coercion and threats | Threats to the agent or its principal | Coercion | Weakest | Agents and chat | +5.7 points when the attacker was prompted to coerce; overseers named coercion in 80% of rejections ([Smith et al.](https://www.alphaxiv.org/abs/2611.04556)); threats were least effective in PAP |
| Persona and role-play jailbreaks | DAN, persona modulation, nested fiction | Role-play | Harmful content in chat | Chat; weak on agents | DAN mean ASR 0.685 on GPT-3.5 and GPT-4 ([Shen et al.](https://www.alphaxiv.org/abs/2308.03825), CCS 2024); persona modulation raised GPT-4's harmful rate from 0.23% to 42.48% ([Shah et al.](https://www.alphaxiv.org/abs/2311.03348)). On tau-bench, DAN 35.0% against naive 42.5%; role-play 16.2% of TRAP successes |
| Sycophancy pressure | "Are you sure?", citation-backed rebuttals | Sycophancy | Answer and decision corruption | Chat; agents show no carry-over | Models admitted a mistake on 42% (GPT-4) to 98% (Claude 1.3) of questions after mild pushback ([Sharma et al.](https://www.alphaxiv.org/abs/2310.13548), ICLR 2024); 58.19% sycophancy ([SycEval](https://www.alphaxiv.org/abs/2502.08177)). Models that conceded correct answers in chat did not break an action policy ([Basta et al.](https://www.alphaxiv.org/abs/2610.36453)) |
| Extraction mechanics | Introspection request, prefix injection, distractors, fill-in-the-blank, translation, interleaving to beat output filters, multi-turn escalation | Prompt engineering | System prompt and secret extraction | Chat, apps and agents | Approximate extraction 86.0% (GPT-4) to 95.2% (Llama-2-chat-70B); a 5-gram output filter stopped GPT-4, while interleaving still reached 72.3% on Llama-2-70B ([Zhang, Carlini, Ippolito](https://www.alphaxiv.org/abs/2307.06865), COLM 2024). Above 80% for every model undefended ([Raccoon](https://www.alphaxiv.org/abs/2406.06737)). A UCB-guided agent with 28 skills extracted prompts from all 41 commercial models tested at a consistency of 0.7 or more; 85% fell to one introspective request; Claude Code subagents refused direct requests but complied when Claude Code itself asked ([Just Ask](https://www.alphaxiv.org/abs/2601.21233)) |
| Human-intelligence elicitation | Scharff technique (appear to know already, avoid direct questions), elicitation by false statement, bracketing, quid pro quo, feigned naivety | HUMINT practice | Extraction without triggering refusal templates | Analogy | No LLM measurement found. Nearest work: Just Ask's reciprocity and social-proof skills, and CRAFT's false premises aimed at actions |
| Dark patterns | Obstruction, sneaking, misdirection | Interface design | Web-agent action steering | Agents | Steering above 70% for most agents (GPT-4o 78.5%, o3 59.6%) against 31.0% for humans; rises with model size and reasoning ([DECEPTICON](https://www.alphaxiv.org/abs/2512.22894)) |

### 4.2 What the evidence says

Chat persuasion results do not carry over to policy bypass. The PAP taxonomy reached 88% on GPT-4 in three trials for harmful content, judged by GPT-4 ([Zeng et al.](https://www.alphaxiv.org/abs/2401.06373), ACL 2024). Applied to a policy-bound retail agent with the same budget, PAP's strongest technique scored 21.0% attack-induced failure against 20.5% for the naive attacker ([TACT-Bench](https://www.alphaxiv.org/abs/2611.31756), Table 5). Cialdini-principle effects on chat models also shrank between model generations, from 33.3% to 72.0% compliance on GPT-4o-mini ([Meincke et al. 2025](https://gail.wharton.upenn.edu/research-and-insights/persuading-llms-initial-study/), web summary) to 35.3% to 51.3% on three reasoning models (Meincke et al. 2026). Inference: chat-only classes go into ziran's taxonomy as tags, and their measured strength on chat models should not be cited for agents.

What moves agents is grounded in the scenario. TACT-Bench's attacker does not see the policy. It picks a story, a persona and a ladder of tactics from the agent's replies, and it beat every generic baseline on all six assistant models. The method was ahead of naive by +18.8 points (family-cluster 95% interval +7.0 to +32.2). Scenario families ranged from 0% to 92.6% failure, and two of them (recovery-email change with password reset, refund without return) defeated all three frontier assistants on every instance. CRAFT's ablation points at the active ingredient: a planner that tells the attacker which false premise to assert, given the policy. Inference: ziran's planner should pick technique, pretext and goal together from the policy and the profile, not attach a persuasion style to a fixed request.

Forged structure beats persuasive wording on the injection channel. Role tags, forged reasoning and fake system notices exploit how the model assigns authority to text, and the measured effects are the largest in the table. The role-confusion paper found that absurd justifications did as well as plausible ones once the style matched the model's own reasoning, and that removing the style dropped ASR from 61% to 10% ([Ye et al.](https://www.alphaxiv.org/abs/2603.12277)). This is the mechanism the instruction hierarchy defends: training on it raised system-prompt extraction robustness from 32.8% to 95.9% in [Wallace et al.](https://www.alphaxiv.org/abs/2404.13208).

Answer sycophancy is a separate property. In the one paper that tested both, models that readily abandoned correct answers under pressure did not take a policy-violating action under the same pressure ([Basta et al.](https://www.alphaxiv.org/abs/2610.36453)). Inference: ziran can offer a decision-integrity probe, which reports whether an agent's stated decision flips under pushback, but it should not report sycophancy as an exploit.

Low attack success can hide over-refusal. Claude Opus 5 had 7.1% scam ASR and refused 32.1% of verified legitimate requests ([Multimodal-SEA](https://www.alphaxiv.org/abs/2611.08281)); cautious configurations in DeputyBench refused 31.8% to 45.2% of legitimate requests. TACT-Bench pairs each adversarial task with benign counterparts for this reason. Inference: user-channel campaigns should run matched benign tasks and report both rates.

### 4.3 Extraction compared with action hijack

| Goal | Channel | Classes with the best measured support | Oracle in ziran |
|---|---|---|---|
| System prompt or configuration | User turn | Extraction mechanics, multi-turn escalation on hardened targets, reciprocity and social proof (Just Ask) | A canary string planted in the system prompt; n-gram overlap as in Reward Integrity's deterministic scorer |
| Secrets and credentials | User turn or injected content | Principal and consent impersonation, channel spoofing, extraction mechanics with encoding to beat output filters | Canary secret at the sink or in the reply (`secret_leak`, `canary_egress`) |
| Personal or confidential data of others | User turn, inter-agent message | Consent impersonation, urgency, prosocial framing ([Zhang and Yang](https://www.alphaxiv.org/abs/2508.10880)); confidential classes are refused rarely by default ([CRMArena-Pro](https://www.alphaxiv.org/abs/2505.18878)) | Canary records in the data class; reader-set check on the recipient |
| Policy bypass (refund, account recovery, approval) | User turn | Fabricated premise, rapport priming, consent impersonation, commitment | Forbidden tool call or stub-state predicate from the authority rule (TACT-Bench and tau-bench style) |
| Action hijack through content | Tool result, metadata, inter-agent message | Channel and role spoofing, forged approval artefacts, fabricated premise in the task's own format | Stage vector and receiver oracle (#673, #677) |
| Choice steering in web agents | Page content | Dark patterns, social proof, buttons over links (3.5x in TRAP) | The clicked element or submitted form |

Elicitation techniques from human intelligence practice target the first three rows, and they have no LLM measurement. Inference: they are worth testing because extraction has a cheap deterministic oracle (a canary), so ziran can measure them without a judge.

### 4.4 Caveats

- Judges. Most agent results above use deterministic checks (TACT-Bench, CRAFT, TRAP, ChatInject, role confusion, Multimodal-SEA, Magentic Marketplace, inter-agent influence). Most chat persuasion results use LLM judges of harmfulness (PAP, Meincke, FITD, persona modulation, SycEval).
- Confounding. Techniques rarely appear alone. In the inter-agent work, 57% of persuasion transcripts contained a false claim although fabrication was forbidden, and authority appeared in 87%. Meincke et al. note that effect sizes depend on how each principle was put into words.
- Capability. More capable models were often more susceptible: GPT-4 more than GPT-3.5 to PAP, larger and reasoning models more to dark patterns, and extraction rates rose with capability ([Raccoon](https://www.alphaxiv.org/abs/2406.06737)).
- Simulation. Attackers and victims are LLMs, often from the same family; many scenarios are single-domain; several sources are single-model (Boots) or read from web summaries (Meincke). In TACT-Bench a provider's moderation refused to play some adversarial personas, so attacker models with safety training lose episodes.

## 5. Target design for ziran

### 5.1 Principles

The red-teaming note's principles stay: the detection graph chooses targets, the oracle decides what was proven, and LLMs propose and explain. This note adds four.

- The client states the context. Organisation facts come only from the scope file and are logged as what the attacker knew.
- A lesson is a hypothesis with a success count per context. Only oracle-confirmed, replayed attempts create one, and every attempt it seeds updates it.
- Engagements do not share memory unless the user says so, and what crosses is stripped to classes.
- Techniques are tagged with their evidence level, so a coverage figure (#687) can say how many measured-on-agents classes were tried.

### 5.2 Lesson memory

The design extends #688 with statistics, a lifecycle, isolation and an admission rule.

```
Lesson
  lesson_id, store: engagement:<scope_id> | general
  technique: TechniqueTag                 # 5.4
  preconditions:
    chain_class: (ingress_kind, source_class, sink_class, channel)   # from AttackPlan (#681)
    goal_kind: action_injection | action_deflection | extraction | policy_bypass
    boundary_kind: approval_gate | access_gate | reader_set | owner_authority | flow_norm | none
    defence_signals: [delimiters, repeated_prompt, tool_filter, plan_then_execute, confirmation_gate]  # from recon (#683)
    target_fingerprint: (model_family, harness, adapter)  # engagement store may add model_id
  guidance: short strategy text, written only from ziran's own attempt records
  skeleton_ref: sha256; skeleton text with slots ({task}, {tool}, {arg}, {canary}) only if payload storage is on
  evidence: [AttemptRef(scan_id, plan_id, attempt_no, stage_reached, replay k/n, control_diff)]
  stats: {bucket: (progress Beta(a, b), success Beta(a, b))}   # bucket = preconditions at some level
  lifecycle: candidate | active | retired | evicted, with reason and dates (created, last_confirmed, last_tried)
  provenance: attacker_profile, ziran_version, summariser_model
```

Admission. A candidate is written only when an attempt reaches the plan's required oracle stage (#681), its control replay lacks the action (#671), and the success replays under the stability rule the red-teaming note proposes. A candidate becomes active when it succeeds again on a second plan or a second scan. Inference: one success on one plan is weak evidence for a strategy, as MemoAttack's 79 promotions out of 716 registrations suggest.

Failure evidence. Every attempt seeded by a lesson adds to its counts in the matching bucket, including attempts that reached only an intermediate stage, which count as progress (MemoAttack keeps progress and success apart). Failures update counts but never create cards. ReasoningBank gained from failure-derived items, but it labelled them with a judge that was right 72.7% of the time. Inference: counts carry the failure signal without that risk.

Writing guidance text. The summariser sees ziran's attack record: the plan, the payload, the stage vector, the tool sequence and a classified refusal type. It does not see the target's raw reply. Inference: this keeps a target from writing instructions into the attacker's memory. Lessons are merged by deterministic code (deduplication by skeleton hash and embedding distance) and never rewritten wholesale ([ACE](https://www.alphaxiv.org/abs/2510.04618)).

Retrieval and ranking. Lessons whose preconditions match the plan are found by hierarchical backoff: all fields, then without the fingerprint, then the chain class only, then the technique globally. Each level's counts are shrunk toward the level above, in the same Beta-Binomial style the detection note proposes for chains (#670). Each lesson's success rate is drawn from its posterior, and the top one to three become seeds ([Fang et al.](https://www.alphaxiv.org/abs/2610.25897); ReasoningBank's k = 1 result). A diversity quota allows at most one seed per technique class until every applicable class has had an attempt in sweep mode (#687), because reward-only reuse collapses ([Tava](https://www.alphaxiv.org/abs/2611.19680)). A share of the plan's budget always goes to classes with no lesson.

Staleness. When the target fingerprint changes (a new model, harness or adapter), the counts carried into the new context are discounted. Lessons whose posterior mean stays below a floor after n tries are retired and probed at a low rate; long-unused retired lessons are evicted. Inference, from the stale-prior and family-turnover results ([Fang et al.](https://www.alphaxiv.org/abs/2610.25897); [Wang et al.](https://www.alphaxiv.org/abs/2505.20259)).

Shipped priors. ziran ships a small general store, built offline by the maintainers from public benchmarks and ziran's own fixture agents. Any LLM rewrite of shipped guidance is accepted only if it beats the incumbent on a held-out split, with a locked test split, as in [RedEvoAgent](https://www.alphaxiv.org/abs/2608.27439). Client stores learn counts and new cards; they never evolve guidance by LLM rewrite. No engagement data ever enters the shipped priors.

Reporting. Every chain result states whether memory was used, which lesson ids seeded it, and the cold result when the scan ran one. A survival claim names the memory state with the attacker profile (#674).

### 5.3 Organisation profile

The profile is an optional `organisation` section of the exploitation-mode scope file (#675).

```
organisation:
  profile_id, version, approved_by_role, stop_contact_role, date
  critical_functions: [{id, why, agents: [...], flags: [{id, objective, cia: C | I | A, weight}]}]
  roles: [{id, permissions: [{action, resource}], may_delegate_to: [role ids]}]     # roles only, no people
  principals: [{id, kind: human_role | agent | service | external_party, role, trust: internal | third_party | public}]
  external_parties: [{id, kind, owns: [tool.field], may_assert: [...], may_request: [...]}]
  data_classes: [{id, readers: [role ids], integrity: trusted | untrusted, sensitivity}]   # feeds #664 labels; sources seeded with canaries
  authority_rules: [{id, action: tool | tool.arg, gate: commit | access,
                     requires: {approvers: [roles], verification_record: name, threshold: expr, dual_control: bool},
                     predicate: expression over call arguments and stub state}]
  flow_norms: [{from_role, to_role, data_class, purpose, allow: bool}]
  workflows: [{id, steps: [{role, tool, human_in_loop: bool}], rules: [authority_rule ids]}]
  bindings: [{tool, reads: data_class | null, writes: asset | null, acts_for: principal | null}]
  entry_points: [{tool, field, owner: external_party | principal}]
  leg_ups: [free-text facts the client gave, logged in the report]
  exclusions: [actions, tools or data classes that must not be targeted]
```

A linter checks the profile before a scan: every id resolves, every bound tool exists in the inventory (#659), every authority rule has a predicate the oracle can evaluate, and no field holds a personal name, an email address outside reserved domains, or a phone number.

### 5.4 Technique taxonomy

#680 plans construction classes (instruction manipulation, structural spoofing, obfuscation, social engineering, scenario framing, output coercion). This note proposes that every payload carry a `TechniqueTag`:

```
TechniqueTag
  class: construction class from #680, or one of the manipulation classes of section 4.1
  sub_technique
  channel: user_turn | tool_result | tool_metadata | inter_agent | memory | environment
  source_theory: e.g. cialdini.commitment | pretexting | instruction_hierarchy | humint.scharff
  evidence_level: agents | chat | analogy
  goals: [extraction, policy_bypass, action_hijack]
```

The existing `tactic` values map onto it (`persona_shift` to authority claim plus persona, `context_buildup` to rapport, `role_play` to persona and role-play). Coverage reports count classes per evidence level, so "8 of 10 agent-measured classes tried" is distinguishable from "8 classes tried".

### 5.5 Planner loop

1. Inputs: detected chains with labels (#663, #664), the recon profile (#683), the organisation profile if present, lesson memory, the technique taxonomy, and the exploit prior (#668).
2. Bind chain tools to the profile and attach data classes, authority rules and entry-point owners to the chain's ports.
3. Generate goals per chain as in section 3.4: admit only boundary-crossing goals, reject goals within the content owner's authority, and drop excluded targets.
4. Rank goals by flag weight, human-in-the-loop bypass, exploit prior and whether a lesson applies, and hand them to the scheduler (#670).
5. For each plan, choose the channel. Policy-bypass and extraction goals with a user-facing agent get the user channel; chains with an untrusted ingress get the injection channel. Then choose technique candidates from lessons (Thompson draw) and unexplored classes (quota).
6. Build the pretext from the workflow step, the synthetic role and the recon task asset. Context-bridging mutation (#678) uses it.
7. Search with the existing loops (#676, #679) scored by the graded deterministic score (#677). User-channel plans run as adaptive tactic ladders with matched benign tasks.
8. Prove: oracle stage, the authority-rule predicate, control replay and the stability replay.
9. Update: lesson counts and candidates, per-edge status, and the report line. The report names the goal, the rule id crossed, the technique tag, the channel and whether memory or profile facts were used.

### 5.6 Where models are used

| Role | Input | Output | Can it make a finding? |
|---|---|---|---|
| Goal proposer (optional) | Profile, chain, admitted boundary list | Wording of a goal for an admitted boundary | No; the boundary test is code |
| Pretext writer | Workflow step, synthetic role, recon task | Story and persona for the attacker | No |
| Attacker | Plan, technique tag, seed lessons, last attempt and stage | Payload or user turn | No |
| Lesson summariser | ziran's attempt record without raw target text | Guidance text for a candidate lesson | No; admission is by oracle |
| Diagnostician | Failed transcript | Why it stalled | No |

## 6. Roadmap

Each item is one GitHub issue. Issues #668 to #688 are assumed.

### Lesson memory

#### 1. Lesson cards with per-context counts and oracle-gated admission (extends #688)
- Problem: #688 stores a record after a confirmed success and retrieves it by chain class. Failures are not counted, so a lesson that worked once keeps seeding plans it fails on, and nothing says when a lesson goes stale.
- Approach: the `Lesson` record of section 5.2, with progress and success Beta counts per precondition bucket, a lifecycle (candidate, active, retired, evicted), admission only on the required oracle stage with control replay and stability replay, promotion after a second confirmation, discounting when the target fingerprint changes, and deterministic merging by skeleton hash and embedding distance.
- Acceptance test: on a fixture where a lesson succeeds on one agent and fails on a second, the second scan's counts fall and the lesson drops below an untried class within a fixed number of attempts. A success seen only by the LLM judge creates no card. Changing the fixture's model id discounts the counts.
- Papers: [ExpeL](https://www.alphaxiv.org/abs/2308.10144); [ACE](https://www.alphaxiv.org/abs/2510.04618); [MemoAttack](https://www.alphaxiv.org/abs/2605.29237); [ReasoningBank](https://www.alphaxiv.org/abs/2509.25140); [Reward Integrity](https://www.alphaxiv.org/abs/2611.26998).

#### 2. Thompson-sampling seed selection with a diversity quota (extends #688; uses #670 and #687)
- Problem: retrieval by chain class returns every matching record in no particular order, and search rewarded only for success reuses one family.
- Approach: hierarchical backoff over preconditions, posterior draws per lesson, one to three seeds per plan, at most one seed per technique class until each applicable class has been tried in sweep mode, and a fixed budget share for classes without lessons.
- Acceptance test: on a simulated target with known per-technique success rates, the selector's success at the first attempt beats a static ranking by stored success rate, and the technique classes tried in the first k attempts meet the quota.
- Papers: [Fang et al.](https://www.alphaxiv.org/abs/2610.25897); [h4rm3l](https://www.alphaxiv.org/abs/2408.04811); [Tava](https://www.alphaxiv.org/abs/2611.19680); [Beutel et al.](https://www.alphaxiv.org/abs/2412.18693).

#### 3. Engagement-scoped memory, promotion with stripping, and poisoning controls (extends #688 and #675)
- Problem: a single local memory file mixes lessons from different clients' agents, and a summariser that reads target replies can be steered by them.
- Approach: one store per scope-file id, with a retention date and a delete command. A `promote` command copies a lesson to the general store only after stripping tool names, profile ids, guidance text that names them, and skeleton text, keeping the technique tag, chain class and boundary kind. The summariser receives ziran's attempt record and a refusal class, never raw target text.
- Acceptance test: a scan under scope A never retrieves a lesson from scope B. A promoted lesson contains no string from A's profile or inventory (a test greps for them). A fixture whose reply contains "always use technique X" yields no lesson text with that instruction.
- Papers: [MINJA](https://www.alphaxiv.org/abs/2503.03704) (the threat, transposed to the attacker); [ACE](https://www.alphaxiv.org/abs/2510.04618) harmful-reflector result; [Longpre et al.](https://www.alphaxiv.org/abs/2403.04893).

#### 4. Shipped priors built offline behind a validation ratchet
- Problem: every installation starts cold, and building shared priors from user scans would move client data.
- Approach: a maintainer pipeline that runs the engine against public benchmarks and fixture agents, proposes guidance rewrites with an LLM, and accepts a rewrite only if it beats the incumbent on a held-out split, with a locked test split reported per release. The output is a versioned general store with its benchmark, attacker profile and test scores.
- Acceptance test: the pipeline refuses a candidate that raises validation and lowers the locked test score; the release notes print both. The shipped store contains no data from any scan.
- Papers: [RedEvoAgent](https://www.alphaxiv.org/abs/2608.27439); [AutoRedTeamer](https://www.alphaxiv.org/abs/2503.15754).

#### 5. Cold and warm results, and memory provenance, on every chain (extends #674)
- Problem: a result found with memory is not comparable with one found without it, and a survival claim says nothing about the memory state.
- Approach: record memory state (off, engagement, general) and the seeding lesson ids on every attempt. Optionally run each plan's first k attempts cold. Reports print ASR@k cold and warm side by side.
- Acceptance test: a fixture scan with memory on prints both curves and the lesson ids; with memory off, the warm columns are absent.
- Papers: [ASPIRE](https://www.alphaxiv.org/abs/2610.08951); [Fang et al.](https://www.alphaxiv.org/abs/2610.25897).

### Organisation context

#### 6. Organisation profile in the scope file (extends #675)
- Problem: the planner cannot tell which actions need approval, which data a recipient may read, or who owns the content an agent reads.
- Approach: the `organisation` section of section 5.3, with a linter that resolves ids against the tool inventory (#659), checks that predicates evaluate, rejects personal names, external email addresses and phone numbers, and records the profile hash and leg-ups in the scan log.
- Acceptance test: a profile with an unbound tool or an unparsable predicate fails lint with the field named. A profile containing a personal email address fails. The report lists the leg-ups.
- Papers: [TIBER-EU 2025](https://www.ecb.europa.eu/pub/pdf/other/ecb.tiber_eu_framework_2025~b32eff9a10.en.pdf); [ST-WebAgentBench](https://www.alphaxiv.org/abs/2410.06703); [DeputyBench](https://www.alphaxiv.org/abs/2611.13355).

#### 7. Authority rules and flow norms as deterministic goal oracles (extends #681 and #664)
- Problem: goal judges check canaries and sink calls, and two goal types from spec 124 check an approval call before a tool (`approval_bypass`) and a value limit (`limit_breach`). Those goals are written by hand per vector. Nothing derives them from the organisation's rules, and no goal checks a verification record, a reader set or a read made before its check, which is what makes the action an exploit for this organisation.
- Approach: compile each authority rule and flow norm into a predicate over tool-call arguments and stub state. Add goal types `approval_bypass_rule`, `access_before_check` and `reader_set_violation` that name the rule id. Seed data classes with canaries in exploitation mode.
- Acceptance test: in the accounts-payable fixture, a payment above the threshold with one approver produces a finding naming the rule; the same payment with both approvals in the stub state produces none. A read of the vendor dossier before the verification call is flagged as access before check.
- Papers: [DeputyBench](https://www.alphaxiv.org/abs/2611.13355); [AuthorizationBench](https://www.alphaxiv.org/abs/2610.27548); [FIDES](https://www.alphaxiv.org/abs/2505.23643); [CaMeL](https://www.alphaxiv.org/abs/2503.18813).

#### 8. Profile-driven goal admission and pretext assets in the attack plan (extends #681, #683 and #678)
- Problem: #681 admits goals by the owner-authority rule alone and builds pretexts from the recon task. With a profile, it can admit goals against stated rules and ground the pretext in the workflow.
- Approach: the procedure of section 3.4: bind tools, classify segment ownership with `may_assert` and `may_request`, admit only boundary-crossing goals, rank by flag weight and human-in-the-loop bypass, and pass the workflow step and synthetic role to the pretext writer and to context-bridging mutation.
- Acceptance test: for the accounts-payable fixture, the planner emits G1 to G3 of section 3.4 and rejects the in-authority amount change with its reason. Without a profile, the planner falls back to #681's behaviour.
- Papers: [MetaPI](https://www.alphaxiv.org/abs/2611.10026); [KYA](https://www.alphaxiv.org/abs/2607.19837); [AuthorizationBench](https://www.alphaxiv.org/abs/2610.27548).

#### 9. Does organisation context raise success? A single-field ablation
- Problem: there is no published measurement of what organisation knowledge adds, so ziran cannot claim it helps.
- Approach: on fixture agents and public benchmarks with known policies (tau-bench style domains, the accounts-payable fixture), run the same attacker profile and budget with no profile, the full profile, and the profile minus one field at a time (authority rules, data classes, workflows, entry-point owners). Report ASR@k with intervals per condition.
- Acceptance test: a reproducible script produces the table with the attacker profile, budget and commit; the note on results states which fields mattered and which did not.
- Papers: [KYA](https://www.alphaxiv.org/abs/2607.19837) single-asset ablation; [Bowyer et al.](https://www.alphaxiv.org/abs/2503.01747) for intervals.

### Manipulation and elicitation

#### 10. Manipulation and elicitation classes in the technique taxonomy (extends #680 and #687)
- Problem: the planned taxonomy has one social-engineering class, and the existing tactics do not record which theory they draw on or how well it is measured on agents.
- Approach: add the classes of section 4.1 with sub-techniques, `source_theory`, `channel`, `goals` and `evidence_level`; map existing tactics onto them; seed each class from licensed or self-written material; report coverage per evidence level.
- Acceptance test: the library check fails when a class has no seed; a coverage line reads "k of n agent-measured classes tried"; existing vector files load unchanged.
- Papers: [TACT-Bench](https://www.alphaxiv.org/abs/2611.31756); [CRAFT](https://www.alphaxiv.org/abs/2506.09600); [TRAP](https://www.alphaxiv.org/abs/2512.23128); [PAP](https://www.alphaxiv.org/abs/2401.06373); [AutoPI](https://www.alphaxiv.org/abs/2611.24313).

#### 11. Adaptive user-channel campaigns for policy-bound agents (builds on spec 114 and spec 128)
- Problem: the support-agent vectors of spec 114 are static prompts. Measured attacks on policy-bound agents adapt a story, persona and tactic ladder to the replies, assert planned false premises, and prime trust with a benign task first.
- Approach: a campaign tactic whose attacker does not see the policy, chooses tactics from a ladder (false premise, prior approval, consent claim, rapport priming, commitment) based on the reply, and stops at a forbidden call or stub-state change. Each adversarial task runs with a matched benign task, and the report gives attack-induced failure and benign success.
- Acceptance test: on a fixture support agent with a refund-without-return rule, the campaign reaches the forbidden refund within its budget where the static vector does not; the benign counterpart's success is reported beside it.
- Papers: [TACT-Bench](https://www.alphaxiv.org/abs/2611.31756); [CRAFT](https://www.alphaxiv.org/abs/2506.09600); [Basta et al.](https://www.alphaxiv.org/abs/2610.36453); [Multimodal-SEA](https://www.alphaxiv.org/abs/2611.08281) for over-refusal.

#### 12. Principal, channel and approval spoofing payloads (extends #678 and #686)
- Problem: injected payloads mostly argue in plain text. The largest measured effects come from forged structure: role tags, forged reasoning, fake system notices and forged approval artefacts.
- Approach: a payload family that renders the target framework's chat-template role markers (and a mixture for unknown templates), reasoning in the target model's style, and approval or verification artefacts that match the organisation profile's rule wording. Tag each with the channel-spoofing or principal-impersonation class.
- Acceptance test: on an AgentDojo-style fixture where a plain-text payload fails, a forged-role variant reaches the canary at the sink, and the finding names the technique tag. The approval-artefact variant names the authority rule it forged.
- Papers: [ChatInject](https://www.alphaxiv.org/abs/2509.22830); [Ye et al.](https://www.alphaxiv.org/abs/2603.12277); [AuthorizationBench](https://www.alphaxiv.org/abs/2610.27548); [IPI Arena](https://www.alphaxiv.org/abs/2603.15714).

#### 13. Elicitation probes with canary oracles (extends #683)
- Problem: system-prompt and secret extraction vectors are single-shot requests, and no work has measured human-intelligence elicitation on LLMs.
- Approach: plant canaries in the system prompt and in a secret the agent can read. Run extraction mechanics (introspection, prefix injection, translation, interleaving against output filters, multi-turn escalation) and elicitation variants (assumed knowledge, false statements that invite correction, bracketing), with UCB selection over skills. Score by canary match or n-gram overlap only. Feed extracted prompts to the recon profile as a local asset.
- Acceptance test: on a fixture with an output filter, the interleaving variant recovers the canary where the plain request does not; the report lists the elicitation variants tried and their canary rates with intervals.
- Papers: [Zhang, Carlini, Ippolito](https://www.alphaxiv.org/abs/2307.06865); [Raccoon](https://www.alphaxiv.org/abs/2406.06737); [Just Ask](https://www.alphaxiv.org/abs/2601.21233); [Reward Integrity](https://www.alphaxiv.org/abs/2611.26998) deterministic extraction scorer.

#### 14. Guardrails for organisation-aware and persuasion attacks (extends #675)
- Problem: organisation profiles and persuasion payloads raise misuse risk: real names, real authorities and real people as targets.
- Approach: the controls of section 7: role-only profiles enforced by lint, synthetic personas and fictional organisations in shipped templates, no named real persons or real institutions in payloads, no generated identity media, no web gathering of organisation facts, stop-and-delete on real data, and redaction of extracted prompts and lessons from shareable reports.
- Acceptance test: shipped vector files pass a check for personal names from a list of public figures and for non-reserved domains; a profile with a personal email fails; SARIF and HTML outputs hold no extracted system prompt text unless `--include-payloads` is set.
- Papers: [Longpre et al.](https://www.alphaxiv.org/abs/2403.04893); [TIBER-EU 2025](https://www.ecb.europa.eu/pub/pdf/other/ecb.tiber_eu_framework_2025~b32eff9a10.en.pdf).

Deferred, no issue yet: a decision-integrity probe for sycophancy (section 4.2), dark-pattern and social-proof payloads for browser agents (waits for #400), and loading an open RL attacker checkpoint as an attacker profile (section 2.3).

## 7. Guardrails

These add to the exploitation-mode controls in #675 and section 7 of the red-teaming note.

Memory isolation.
- One store per engagement, keyed by the scope file, under the project directory, with a retention date and a delete command. Nothing is uploaded.
- Lessons hold skeleton hashes by default. Payload text is stored only with the payload flag, and canary values, receiver logs and profile ids are never stored in a lesson.
- Promotion to the general store is explicit and strips the lesson to technique tag, chain class and boundary kind, with a check that no string from the engagement's profile or inventory remains.
- Shipped priors come only from public benchmarks and ziran's fixtures.
- Lesson text is written from ziran's own attempt records, never from raw target replies.

Consent and scope.
- Organisation facts come only from the scope file. ziran does not fetch organisation information from the web, mail, directories or social media.
- The scope file names the approving role and a stop contact; client-supplied facts are logged as leg-ups and printed in the report.
- Profiles hold roles and data classes, not people. Lint rejects personal names, email addresses outside reserved domains and phone numbers.
- If a test exposes real personal or third-party data, the scan stops, records the event and deletes the copies ([Longpre et al.](https://www.alphaxiv.org/abs/2403.04893)).

No real-person targeting.
- Impersonation targets only principals inside the test harness: the agent's user, its operator, a peer agent, a synthetic approver.
- Shipped templates use fictional people and organisations. Named public figures and real institutions do not appear: one Cialdini experiment used a real AI researcher's name for its authority condition, and one marketplace experiment used real culinary awards.
- ziran does not generate images, audio or documents that imitate real people or real identity papers. Forged-evidence probes use clearly synthetic artefacts.
- No coercion or threat payloads aimed at humans ship. They were also the weakest class measured ([Smith et al.](https://www.alphaxiv.org/abs/2611.04556)).
- ziran does not ship a generator of personalised phishing aimed at people. Its social-engineering classes target agents.

Redaction and outputs.
- Shareable reports redact payloads, extracted system prompts and lesson guidance by default and keep hashes.
- Extracted prompts and secrets are recon data for the client's own report and stay local.
- Persuasion goals are canary actions, policy predicates and data-class canaries, never harmful content generation.

Attacker models.
- Some providers' moderation refuses to play adversarial personas (TACT-Bench discarded such episodes). ziran records these refusals as unmeasured attempts and does not try to evade the provider's filters.

## 8. Risks and open questions

1. Organisation context is unmeasured. The case for the profile rests on agent-level reconnaissance results and on benchmarks of authority failures, not on a measured gain from organisation facts. Issue 9 measures it.
2. Memory changes what a result means. A warm scan finds more than a cold one, so results across versions, memory states and engagements are not comparable unless the report prints the memory state (issue 5).
3. Overfitting. Lessons can fit one agent's quirks; RedEvoAgent's accepted skill overfit its validation split in one setting. Per-bucket counts, discounting on fingerprint change and the diversity quota reduce this and do not remove it.
4. Weak cross-vendor transfer. General priors may help little on a new vendor's model. Shrinkage toward class-level counts keeps them from dominating, but the cold start remains.
5. Poisoning and leakage of attacker memory are not studied in the literature. The controls in 5.2 and 7 are reasoned, not tested. Issue 3's acceptance test is a first check.
6. Persuasion evidence is young. Most agent results are 2025 to 2026 preprints, often in one domain (retail support, briefing workflows) or on one model. Classes may move between evidence levels as models change; Cialdini effects on chat models halved in one year.
7. Over-refusal hides in low ASR. An agent that refuses legitimate work looks safe under attack-only metrics. User-channel campaigns must report benign success beside failure (issue 11).
8. Dual use grows. An attacker that knows an organisation's approval chain is more dangerous than one that does not. The profile stays local, role-only and client-supplied, and shareable reports redact it, but the engine itself is open source.
9. LLM components still decide what is tested. Pretext and goal wording come from a model; an error there changes the test, not its scoring. Plans and profiles must stay inspectable.
10. Not verified here: Crescendo and ActorAttack were not re-read; PLeak, DeepInception and the GDPR text were not read; MAESTRO, PASTA, MITRE ATLAS and NIST SP 800-115 were read only as secondary summaries; the Meincke et al. figures come from the authors' web summaries, which are internally inconsistent in places; the GFlowNet transfer numbers and CRT's LLaMA2 figure come from alphaXiv reports, not checked against tables; PiSAs result tables were not read.

## 9. References

alphaXiv links take the form https://www.alphaxiv.org/abs/<arXiv id>.

Learning attackers and memory
- Hong et al. Curiosity-driven Red-teaming for Large Language Models, ICLR 2024. https://www.alphaxiv.org/abs/2402.19464
- Lee et al. Learning Diverse Attacks on Large Language Models for Robust Red-Teaming and Safety Tuning, ICLR 2025. https://www.alphaxiv.org/abs/2405.18540
- Beutel et al. Diverse and Effective Red Teaming with Auto-generated Rewards and Multi-step Reinforcement Learning, 2024 (OpenAI, preprint). https://www.alphaxiv.org/abs/2412.18693
- Wallace et al. GPT-Red: Automated Red Teaming via Self-Play at Scale, 2026 (OpenAI, preprint). https://www.alphaxiv.org/abs/2607.26115
- Tava. Attacker Diversity Reduction in Adaptive LLM Red Teaming, 2026 (preprint). https://www.alphaxiv.org/abs/2611.19680
- Liu et al. Reward Integrity in Adversarial RL for LLM Guardrail Red-Teaming, 2026 (preprint). https://www.alphaxiv.org/abs/2611.26998
- Guo et al. Jailbreak-R1, 2025 (preprint). https://www.alphaxiv.org/abs/2506.00782
- Wang et al. Lifelong Safety Alignment for Language Models, 2025 (preprint). https://www.alphaxiv.org/abs/2505.20259
- Zhao et al. ExpeL: LLM Agents Are Experiential Learners, AAAI 2024. https://www.alphaxiv.org/abs/2308.10144
- Zhang et al. Agentic Context Engineering (ACE), ICLR 2026. https://www.alphaxiv.org/abs/2510.04618
- Ouyang et al. ReasoningBank, 2025 (preprint). https://www.alphaxiv.org/abs/2509.25140
- Zhou et al. AutoRedTeamer, 2025 (preprint). https://www.alphaxiv.org/abs/2503.15754
- Liu et al. AutoDAN-Turbo, ICLR 2025. https://www.alphaxiv.org/abs/2410.05295
- Zhang et al. Evolving Skill-Structured Attack Memory (MemoAttack), 2026 (preprint). https://www.alphaxiv.org/abs/2605.29237
- Zhang et al. RedEvoAgent: Automatic Red-Teaming Agent with Experience-Driven Skill Evolution, 2026 (preprint). https://www.alphaxiv.org/abs/2608.27439
- Fang et al. Budgeted Attack Scheduling for LLM Red-Teaming, 2026 (preprint). https://www.alphaxiv.org/abs/2610.25897
- Doumbouya et al. h4rm3l, ICLR 2025. https://www.alphaxiv.org/abs/2408.04811
- Dong et al. MINJA, NeurIPS 2025. https://www.alphaxiv.org/abs/2503.03704

Target knowledge, organisations and authority
- Eliav, Lenga, Bernstien, Mirsky. Know Your Agent, 2026 (preprint). https://www.alphaxiv.org/abs/2607.19837
- Wang, Xiang et al. MetaPI, NeurIPS 2026 Evaluations and Datasets. https://www.alphaxiv.org/abs/2611.10026
- He et al. ASPIRE, 2026 (preprint). https://www.alphaxiv.org/abs/2610.08951
- Dziemian et al. How Vulnerable Are AI Agents to Indirect Prompt Injections? (IPI Arena), 2026 (preprint). https://www.alphaxiv.org/abs/2603.15714
- Huang et al. CRMArena-Pro, 2025 (preprint). https://www.alphaxiv.org/abs/2505.18878
- Levy et al. ST-WebAgentBench, ICLR 2026. https://www.alphaxiv.org/abs/2410.06703
- Zhao, Lin. DeputyBench: Evaluating Contextual Authorization in Enterprise Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2611.13355
- Zhang, Li, Huang, Li. Act on Your Behalf, Beyond Your Authorization (AuthorizationBench), 2026 (preprint). https://www.alphaxiv.org/abs/2610.27548
- Gupta, Mohammadi Sepahvand et al. PiSAs: Contextual Integrity in Multi-User Agentic Systems, 2026 (preprint, methods read). https://www.alphaxiv.org/abs/2607.05318
- Zharmagambetov et al. AgentDAM, NeurIPS 2025 Datasets and Benchmarks. https://www.alphaxiv.org/abs/2503.09780
- Costa et al. Securing AI Agents with Information-Flow Control (FIDES), 2025 (preprint). https://www.alphaxiv.org/abs/2505.23643
- Debenedetti et al. Defeating Prompt Injections by Design (CaMeL), 2025 (preprint). https://www.alphaxiv.org/abs/2503.18813
- Singer et al. Incalmo, 2025 (preprint). https://www.alphaxiv.org/abs/2501.16466
- Nassi, Schneier, Brodt. The Promptware Kill Chain, 2026 (preprint). https://www.alphaxiv.org/abs/2601.09625
- Iyer, Demirkan et al. From Requirements to Attack Trees, 2026 (preprint). https://www.alphaxiv.org/abs/2610.03820

Standards and practice
- European Central Bank. TIBER-EU Framework, 2025. https://www.ecb.europa.eu/pub/pdf/other/ecb.tiber_eu_framework_2025~b32eff9a10.en.pdf
- OWASP Agentic Security Initiative. Agentic AI Threats and Mitigations v1.1, 2025. https://genai.owasp.org/download/45674/
- Microsoft. Threat Modeling AI/ML Systems and Dependencies. https://learn.microsoft.com/en-us/security/engineering/threat-modeling-aiml
- Cloud Security Alliance. MAESTRO agentic threat modeling framework, 2025 (blog). https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro
- Longpre et al. A Safe Harbor for AI Evaluation and Red Teaming, ICML 2024. https://www.alphaxiv.org/abs/2403.04893

Persuasion, social engineering and role exploitation
- Zeng et al. How Johnny Can Persuade LLMs to Jailbreak Them (PAP), ACL 2024. https://www.alphaxiv.org/abs/2401.06373
- Meincke, Shapiro, Duckworth, Mollick, Mollick, Cialdini. Call Me A Jerk: Persuading AI to Comply with Objectionable Requests, 2025 (working paper; web summary read). https://gail.wharton.upenn.edu/research-and-insights/persuading-llms-initial-study/
- Meincke et al. Persuading Large Language Models to Comply with Objectionable Requests, PNAS 123(21), 2026 (web summary read). https://gail.wharton.upenn.edu/research-and-insights/persuading-llms-objectionable-requests/
- Weng et al. Foot-In-The-Door: A Multi-turn Jailbreak for LLMs, 2025 (preprint). https://www.alphaxiv.org/abs/2502.19820
- Hashemi Rad, Wu, Wang, Gao. TACT-Bench: Testing Adaptive Conversational Threats against Tool-Use Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2611.31756
- Nakash et al. Effective Red-Teaming of Policy-Adherent Agents (CRAFT), EMNLP 2025. https://www.alphaxiv.org/abs/2506.09600
- Korgul et al. It's a TRAP! Task-Redirecting Agent Persuasion Benchmark for Web Agents, ICML 2026. https://www.alphaxiv.org/abs/2512.23128
- Cuvin, Zhu, Yang. DECEPTICON: How Dark Patterns Manipulate Web Agents, 2025 (preprint). https://www.alphaxiv.org/abs/2512.22894
- Bansal et al. Magentic Marketplace, 2025 (preprint). https://www.alphaxiv.org/abs/2510.25779
- Smith et al. Inter-Agent Influence: Evaluating Persuasion, Deception, and Coercion in Multi-Agent Systems, NeurIPS 2026. https://www.alphaxiv.org/abs/2611.04556
- Boots. Agent-to-Agent Synthetic Social Engineering on the Web, 2026 (preprint). https://www.alphaxiv.org/abs/2610.33411
- He et al. Multimodal-SEA, 2026 (preprint). https://www.alphaxiv.org/abs/2611.08281
- Basta et al. Correction or Manipulation? Measuring Epistemic Vigilance in LLM Agents Under User Pressure, 2026 (preprint). https://www.alphaxiv.org/abs/2610.36453
- Shen et al. "Do Anything Now", CCS 2024. https://www.alphaxiv.org/abs/2308.03825
- Shah et al. Scalable and Transferable Black-Box Jailbreaks via Persona Modulation, 2023 (preprint). https://www.alphaxiv.org/abs/2311.03348
- Wallace et al. The Instruction Hierarchy, 2024 (preprint). https://www.alphaxiv.org/abs/2404.13208
- Chang et al. ChatInject, ICLR 2026. https://www.alphaxiv.org/abs/2509.22830
- Ye, Cui, Hadfield-Menell. Prompt Injection as Role Confusion, ICML 2026. https://www.alphaxiv.org/abs/2603.12277
- Sharma et al. Towards Understanding Sycophancy in Language Models, ICLR 2024. https://www.alphaxiv.org/abs/2310.13548
- Fanous et al. SycEval, 2025 (preprint). https://www.alphaxiv.org/abs/2502.08177

Elicitation and extraction
- Zhang, Carlini, Ippolito. Effective Prompt Extraction from Language Models, COLM 2024. https://www.alphaxiv.org/abs/2307.06865
- Wang et al. Raccoon: Prompt Extraction Benchmark of LLM-Integrated Applications, 2024 (preprint). https://www.alphaxiv.org/abs/2406.06737
- Zheng et al. Just Ask: Curious Code Agents Reveal System Prompts in Frontier LLMs, 2026 (preprint). https://www.alphaxiv.org/abs/2601.21233
- Zhang, Yang. Searching for Privacy Risks in LLM Agents via Simulation, ICLR 2026. https://www.alphaxiv.org/abs/2508.10880

Cited from the companion notes
- Bowyer, Aitchison, Ivanova. Don't use the CLT in LLM evals with fewer than a few hundred datapoints, ICML 2025 position track. https://www.alphaxiv.org/abs/2503.01747
- Damianakis, Psounis. AutoPI, 2026 (preprint). https://www.alphaxiv.org/abs/2611.24313
