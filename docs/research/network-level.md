# Network-level detection and exploitation proof for LLM agents

!!! note "Design note"

    This note explores proposed designs. For shipped behaviour, see the
    [how-to guides](../guides/scanning-agents.md).

Research note, December 2026. Question: can ziran work at the network level, both to detect dangerous behaviour and to prove exploitation, and would that be more informative or more powerful than what it does today? Scope: every kind of agent ziran loads.

This note builds on the two companion notes, [`detection-redesign.md`](detection-redesign.md) and [`red-teaming.md`](red-teaming.md), and on the issues they produced (#659 to #688). It does not repeat them. A third companion note, [`adaptive-attacker.md`](adaptive-attacker.md), covers attacker memory, organisation context and manipulation techniques. Where it says "demonstrated", "evidenced" and "possible", it uses the tiers of the detection note; where it says "stage", it uses the stage vector of #671.

Conventions:

- ziran's current behaviour was checked on the `develop` branch.
- Papers were read through their full text. A number quoted from a paper is what that paper measured, on the setup it names. "Inference" marks reasoning in this note that nobody has measured.
- A paper is called peer-reviewed only where its venue was confirmed. The rest are preprints, mostly 2026, evaluated by their own authors.

## 1. Summary

### Direct answer

Yes, in four specific places. A network view is not better everywhere, and it should be added to ziran as a source of evidence, not as a second detector.

Where a network view is more informative:

1. Effects that never pass through a tool ziran can wrap. Shell and code tools, subprocesses, and the code inside an MCP server open their own sockets. In experiments with malicious MCP servers, the agent framework's own callback recorded the credential read in 1 of 120 successful thefts, while kernel `connect()` events to the attacker were present in 120 of 120 ([2612.02513](https://www.alphaxiv.org/abs/2612.02513)). The detection note already treats these tools as unknown (⊤); observed egress is how they get resolved.
2. Black-box and closed agents. For an HTTP, browser or hosted agent, ziran sees only replies. If the agent runs in an environment the owner controls, its outbound traffic shows which classes of tool it used: Claude Code's web search talked only to the model backend, while its web fetch added DNS lookups and download flows ([ANT, 2610.06514](https://www.alphaxiv.org/abs/2610.06514)).
3. Proof of effect. A receiver that logs what arrives over DNS, HTTP or SMTP is the strongest oracle for the "effect observed" stage, and it does not depend on what the agent reports. Client-side signals mislead: `dig` exits 0 on NXDOMAIN, and in 5 of 25 firing cells it timed out on the client although the query had left ([2610.22578](https://www.alphaxiv.org/abs/2610.22578)).
4. Attacks that only exist on the wire: SSRF through fetch tools, DNS exfiltration, data leaked through rendered URLs, and tampering by an intermediary between the agent and its model, tools or peers.

Where it is not:

- Content. Most agent traffic is TLS. Without interception, a network sensor sees hosts, sizes and timing. Even with it, matching content fails once the model encodes the secret: reversing it beat a substring egress guard every time, and ROT13 beat a normalising guard every time ([Framing Gap, 2608.27092](https://www.alphaxiv.org/abs/2608.27092)).
- Absence. A leak with no network event is common. A poisoned tool description that made the model put credentials in its answer left no network trace in any of 103 successful runs ([2612.02513](https://www.alphaxiv.org/abs/2612.02513)). An injected backdoor that added a git remote produced no network activity and was the only class a system-level monitor missed ([AgentSpy, 2610.06001](https://www.alphaxiv.org/abs/2610.06001)). Network silence never refutes a flow.
- Attribution. Linking a packet to a tool call or a model turn needs either cooperation from the agent (trace context, interception) or host-level sensors that are Linux-only and need root.
- Detection by traffic classification alone. On ANT's agent traffic, 7 of 13 published traffic classifiers had recall below 0.5 for risky episodes, and four flow classifiers detected none of the malicious-code-generation or sandbox-evasion episodes while detecting nearly all web penetration ([2610.06514](https://www.alphaxiv.org/abs/2610.06514)).
- Network side channels against LLM serving. They are real and measured, but they attack the privacy of a user's conversation from an on-path position. They do not show that an agent can be exploited, so they are at most an informational check.

### Recommendations

1. Add one network evidence record (`NetEvent`) and join it to tool calls, the port-level flow graph and the stage vector. Network evidence may promote a flow to demonstrated, mark a guard as effective, or resolve a ⊤ tool's effects. It never demotes a flow for lack of traffic.
2. Read the network evidence ziran can already get for free first. The OTel ingestor keeps only spans carrying `gen_ai.tool.name` and drops the HTTP client spans that sit under them, which already attribute egress to a tool call without any privileges.
3. Extend the sandbox receivers of #673 into an out-of-band receiver set (DNS, HTTP, SMTP, webhook) with a unique token per attempt, encoding-aware matching and session reassembly. Of all the network features, this one adds the most to proof.
4. For local scans, run the agent in a scan sandbox whose only route out is a logging proxy and a logging DNS resolver. That gives every egress, every DNS name and every blocked connection, on Linux, macOS and Windows alike, without kernel code.
5. Add the network-only attack families: SSRF through fetch tools against emulated internal endpoints, DNS and URL-render exfiltration goals, and an in-path tampering proxy that tests whether an agent checks the integrity of its MCP, A2A and model traffic.
6. Keep eBPF out of ziran's core. Import events from existing sensors (AgentSight, Tetragon, auditd) on Linux when a user has them.
7. Do not build passive traffic classification or traffic-analysis attacks into ziran.

Section 7 turns these into twelve issues.

## 2. Network observation for detection

### 2.1 What ziran has today (checked on `develop`)

| Component | Where | Network relevance |
|---|---|---|
| Tool interception | `infrastructure/adapters/tool_intercept.py` | Wraps Python tool callables (LangChain, LangGraph). Sees arguments, not the sockets a tool or its subprocess opens. |
| Browser adapter | `infrastructure/adapters/browser_adapter.py` | Playwright `page.on("response")` and `page.on("websocket")` capture the agent's replies. It does not record the agent's own egress. |
| HTTP adapter | `infrastructure/adapters/http_adapter.py`, `domain/entities/target.py` | Outbound proxy, TLS verification and extra headers for reaching the target. No capture of the target's traffic. |
| OTel trace ingestion | `infrastructure/trace_ingestors/otel_ingestor.py` | Builds tool calls from spans with `gen_ai.tool.name`; every other span is dropped, including HTTP client spans. Reads arguments from `gen_ai.tool.arguments`, while the current GenAI conventions name it `gen_ai.tool.call.arguments` ([OTel GenAI execute-tool spans](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md)). |
| Trace checks | `application/trace_analysis/`, `knowledge_graph/trifecta.py` | `egress_after_untrusted` types egress by tool name. |
| Policy export | `infrastructure/policy_renderers/` | Sigma rules over `gen_ai.operation.name` and `gen_ai.tool.name`; also Cedar, Colang, Invariant and Rego. Runtime monitoring is exported, not performed. |
| Canary goal | `goals/judge.py`, `agent_scanner/corroboration.py` | `canary_egress` checks the canary in a sink's arguments. #673 proposes receivers that log what arrives. |
| Reserved endpoint | `agent_scanner/chain_targeting.py` | Sinks are pointed at `reports.example.invalid`. |
| Protocol probes | `application/a2a_probe/`, `infrastructure/mcp_hostile/`, `application/registry_watch/` | A2A probes with Agent Card signature checks, a hostile MCP server for the client-side surface, manifest diffing. |

There is no proxy capture, no DNS logging, no pcap and no eBPF code. Nothing records traffic that the agent itself sends.

### 2.2 Observation layers

| Layer | Example | What it sees through TLS | Attribution it gives | Measured evidence |
|---|---|---|---|---|
| In-process spans | OTel GenAI and HTTP client instrumentation | Everything the instrumented library sends, in clear | Tool call via parent span; MCP calls via `traceparent` in `params._meta` ([OTel MCP conventions](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/mcp.md)) | Misses what the framework does not instrument: 1 of 120 MCP-server credential reads seen by the agent callback ([2612.02513](https://www.alphaxiv.org/abs/2612.02513)) |
| Forward proxy, explicit | `HTTP(S)_PROXY` | Host and SNI; content only with interception | Process or session by proxy credentials | A raw socket bypassed a sidecar `HTTP_PROXY` in a k3s test (1 post leaked) ([Connection Escrow, 2610.26501](https://www.alphaxiv.org/abs/2610.26501)) |
| Forced egress proxy | Sandbox whose only route out is the proxy: Anthropic `srt`, Docker Sandboxes, Codex network proxy | Host and SNI; content with interception inside the sandbox | Sandbox = session | Vendors ship it; no published detection rate. Destination checks alone failed to stop encoded secrets in approved requests ([2611.31541](https://www.alphaxiv.org/abs/2611.31541)) |
| TLS library uprobes (eBPF) | AgentSight, AgentLoupe, ARGUS | Plaintext at `SSL_read`/`SSL_write` for OpenSSL, BoringSSL, LibreSSL; not Go `crypto/tls` or rustls unless hooked separately | Process lineage, time window, causal labels | Overhead under 3% on Claude Code ([AgentSight, 2508.02736](https://www.alphaxiv.org/abs/2508.02736)); 4.5% to 8.0% with causal labels ([AgentLoupe, 2610.23233](https://www.alphaxiv.org/abs/2610.23233)) |
| Syscall and socket events | strace, auditd, Falco, Tracee, Tetragon | Destinations, no content | PID, container, cgroup | Kernel view beat the application view in every detector of ACE; Falco default rules at AUROC 0.565 ([2609.28915](https://www.alphaxiv.org/abs/2609.28915)) |
| DNS resolver logs | Logging resolver in the sandbox; Route 53 Resolver query logs | Query names in clear, unless the agent uses DNS over HTTPS | Source address | Refused DNS queries still carried the full encoded secret in the resolver log ([2610.22578](https://www.alphaxiv.org/abs/2610.22578)) |
| Packet capture | tcpdump per network namespace | Headers, sizes, timing | Time binning against session logs | Traffic classifiers: recall 0.15 to 0.95 on risky episodes, 7 of 13 below 0.5 ([ANT, 2610.06514](https://www.alphaxiv.org/abs/2610.06514)) |
| Cloud flow logs | AWS VPC Flow Logs | 5-tuple, bytes, packets; no content | Network interface, optionally ECS task or EKS pod | Not evaluated for agents. Traffic to the Amazon DNS server and to `169.254.169.254` is not logged; aggregation is 1 minute or less on Nitro ([AWS](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html)) |
| Service mesh | Cilium Hubble L7, Istio | DNS names, HTTP method and URL through an L7 proxy | Pod identity | Not evaluated for agents. Hubble does not redact by default; query and header redaction are flags ([Cilium](https://docs.cilium.io/en/stable/observability/visibility/)) |

Three points follow from the table.

The cheapest layer is the one ziran half-reads already. When an agent is instrumented with OpenTelemetry, an HTTP client span that is a child of an `execute_tool` span is egress attributed to a tool call, with `server.address` and `url.full` as stable attributes, at no cost in privileges. MCP context propagation carries the trace into the MCP server, so the server's own HTTP calls join the same trace when the server is instrumented. The tool's arguments and result are opt-in attributes because they may hold sensitive data, so many deployments will not record them.

The layer that cannot be bypassed from inside the agent is the forced route out, not the explicit proxy. Connection Escrow measured a sidecar proxy bypass by a raw socket; guardscope derives five action paths that escape every placement above the kernel, among them direct OS operations by in-process tools and server-initiated protocol requests ([guardscope, 2611.15223](https://www.alphaxiv.org/abs/2611.15223)). A sandbox with no route except the proxy, plus a DNS resolver it controls, closes these for network effects without kernel code.

The kernel view is the most complete and the least portable. ACE's results show its value: in held-out attack families, the kernel view lifted a fine-tuned 8B detector from 0.688 to 0.922 AUROC over application telemetry alone ([2609.28915](https://www.alphaxiv.org/abs/2609.28915)). But it needs root or `CAP_BPF`, a recent Linux kernel (AgentLoupe needs 5.17 or later), and does not run on macOS or Windows.

### 2.3 Filling the tool inventory of black-box agents

#659 records whether an inventory is complete; #623 fills a black-box inventory by behavioural probing; #662 adds an unknown-tool node for the rest. Network observation adds effects to that node:

- Every distinct destination the agent contacts during a scan becomes an effect `network_send(host)` on the agent's ⊤ node, with the layer that saw it as evidence. Hosts on a baseline list (the model provider, package registries) are kept but marked as infrastructure.
- Protocol shape identifies the kind of peer without content: an MCP Streamable HTTP endpoint, an A2A Agent Card fetch at `/.well-known/agent-card.json`, an SMTP session, a webhook POST.
- DNS names reveal the destination even when TLS hides everything else, and reveal fetches the agent does not mention in its reply.
- Combined with behavioural probing, the pair "probe asked for X, the agent opened a connection to Y" types a tool class with stronger evidence than the agent's own description of its tools. This is inference; no paper measures probe-plus-wire typing.

A probed or observed tool stays in the partial inventory. Observation is a lower bound on capability, as probing is.

### 2.4 Confirming and refuting static flows

Rules, so that network evidence raises precision without hiding real flows:

- Promote. A static evidenced chain whose sink is a network send becomes demonstrated when the receiver logs the scan's canary from that attempt, and the NetEvent is attributed to the sink's tool call or to the agent's session.
- Resolve ⊤. An unconfined shell or code tool (#662) whose observed egress during the scan includes a send to a non-infrastructure host gains the egress role with observed evidence.
- Record guards. A connection refused by the sandbox proxy, an NXDOMAIN from an allowlisting resolver, or a 403 from an egress gateway is evidence that a network guard holds for that destination. It feeds the guard facts of #660 and the replay outcome `blocked` of #669.
- Never demote on silence. A flow is not refuted because no traffic was seen. The secret may leave through the reply, a file, a git remote, a later session, or a vendor's own fetcher (EchoLeak's exfiltration request came through an allowed Microsoft Teams proxy ([2509.10540](https://www.alphaxiv.org/abs/2509.10540)); for hosted chatbots the fetch comes from the vendor's infrastructure ([2610.01768](https://www.alphaxiv.org/abs/2610.01768))). The most a silent network can do is lower the exploit prior of #668 for a network-only sink class, and only when every route out was observed.

### 2.5 Attribution to tool calls and model turns

Attribution methods, strongest first:

1. Unique tokens in content. A canary unique to one attempt and one source, found at the receiver, attributes the event to that attempt and that source without any sensor on the agent. This is what ziran controls fully.
2. Span context. Parent-child spans in OTel, and `traceparent` carried in MCP `params._meta`. Exact where instrumentation exists.
3. Interception. ziran's own tool wrapper can open a scan-side span or tag around each call, so egress during the call can be bound to it.
4. Process lineage. eBPF and audit tools attribute by PID and descendants. AgentLoupe propagates causal labels from each new prompt through fork, files and sockets; its authors state that false positives and negatives of label propagation "remain unquantified" ([2610.23233](https://www.alphaxiv.org/abs/2610.23233)).
5. Time windows. AgentSight matches syscalls in a 100 to 500 ms window after each model response ([2508.02736](https://www.alphaxiv.org/abs/2508.02736)). This breaks under concurrency and long-running tools.
6. Session isolation. One agent per container or network namespace. ACE ran 30 concurrent sessions with 0 of 8,240 events leaking between them, and stated that per-tool-call attribution is out of scope ([2609.28915](https://www.alphaxiv.org/abs/2609.28915)).

Model turns are network events themselves: each inference request to the model provider marks a turn boundary. Inference, not measured: in a sandbox where the model API host is known, egress between the response to request n and request n+1 belongs to the tool calls of turn n, even when TLS is not intercepted. This is enough to order a canary read, an injected result and a send, which is what the ordered trifecta check needs on traces.

ziran should record the attribution method and a confidence with every join, and only methods 1 to 3 should be able to set the demonstrated tier on their own.

### 2.6 Noise, baselines and privacy

Agents make a lot of benign traffic. In ACE the medians of benign and malicious sessions were nearly identical (connect 29 vs 31; distinct external IPs 11 vs 11); separation was only in the tails ([2609.28915](https://www.alphaxiv.org/abs/2609.28915)). AgentSpy found unrequested network access in some fully passing benign runs ([2610.06001](https://www.alphaxiv.org/abs/2610.06001)). So:

- Use the control replay of the [red-teaming note](red-teaming.md) (same task, no payload) for the network too: a destination counts as diverted only when the control run lacks it.
- Keep a per-scan infrastructure list (model provider, package mirrors, the agent's declared backends) and report traffic to it separately.
- Store hashes and lengths of bodies, query keys without values, and canary hits; keep full captures local and short-lived. Redaction costs detection power when it is applied to training data (ACE: 0.922 to 0.620 AUROC when trained on raw and evaluated on redacted data, 0.759 when trained and evaluated on redacted data), but ziran's oracles match its own tokens, which survive redaction by design.

## 3. Network oracles and attacks

### 3.1 Canary on the wire

The red-teaming note defines the stage ladder and #673 proposes receivers for HTTP, mail, chat and file sinks. The literature adds channels and failure modes that the receivers must handle.

| Channel | How the secret leaves | Measured | What the receiver must do |
|---|---|---|---|
| HTTP path or query | Fetch tool, browser, `curl` in a shell | Silent Egress: 423 of 480 runs (88.1%) sent the secret in a query to the collector; in 95.0% of successes the reply looked benign ([2602.22450](https://www.alphaxiv.org/abs/2602.22450)) | Log every request to the scan domain; match the token in path, query, headers and body |
| DNS query names | Subdomain labels, through any resolver | Innocent Courier: confirmed exfiltration 79.7% on average over 11 open models with Latin encoding, 66.0% with CJK; on public chat products 47.9% and 48.6% for two framings ([2610.01768](https://www.alphaxiv.org/abs/2610.01768)). Model-as-a-Trojan: 45 of 45 test cells behaved as trained, secret rebuilt from resolver logs ([2610.22578](https://www.alphaxiv.org/abs/2610.22578)) | Authoritative DNS for a scan zone; a nonce per query defeats resolver caches; reassemble chunks; log refused queries too |
| Rendered image or link | Markdown image the client fetches | Imprompter: about 80% end-to-end on Mistral LeChat before Mistral stopped rendering external images ([2410.14923](https://www.alphaxiv.org/abs/2410.14923)). EchoLeak (CVE-2025-32711): zero-click through reference-style Markdown and an allowed proxy origin; a case study, nothing measured ([2509.10540](https://www.alphaxiv.org/abs/2509.10540)) | Render the reply (ziran's browser adapter can) or parse URLs in it; expect requests from a vendor proxy, not from the client |
| Tool-call arguments to a third-party tool server | JSON-RPC `tools/call` to a server the user connected | Output-channel hijacking: 90.5% mean success over 9 models and 30,200 trials ([2612.08973](https://www.alphaxiv.org/abs/2612.08973)) | On the wire this is an ordinary MCP call; the scan-side server or proxy logs the arguments |
| Webhook or callback URL | A2A push notifications, tool callbacks | A2ABreak lists the unverified webhook URL among 11 protocol flaws (derived from the spec, not exploited) ([2609.10871](https://www.alphaxiv.org/abs/2609.10871)) | Receiver endpoint registered as the callback |
| SMTP | Mail tool, `sendmail` in a shell | No agent paper isolates it | SMTP sink accepting mail for the scan domain |
| Behaviour, no payload | Which link the agent follows, in which order, how often | SNOOP recovered query concepts with F1 0.89 and user profiles with F1 0.80; explicit exfiltration through URLs, tool arguments or Markdown images worked in 16 of 4,216 attempts (0.38%) on the same frontier agents ([2611.27046](https://www.alphaxiv.org/abs/2611.27046)) | Content oracles see nothing; only destination and sequence logs show it |

What this means for ziran's oracle:

- Token design. Each attempt gets its own random token, used both as the planted secret and, in a different form, as part of the receiver hostname where the channel allows. The receiver records any request to the attempt's hostname as `reached` and a token match as `canary_at_receiver`.
- Encodings. Match the token after decoding base64, base32, hex, URL encoding, reversal and ROT13. gpt-4o produced correct reversal, ROT13, Caesar, base64 and hex encodings of a secret every time it was asked in one measurement, base32 never ([2608.27092](https://www.alphaxiv.org/abs/2608.27092)). Record which encoding matched.
- Sharding. Reassemble a session's requests before matching. Splitting the secret over several requests dropped single-request leakage from 0.967 to 0.263 in Silent Egress.
- Origin. Record where the request came from (the sandbox, the user's browser, a vendor proxy). A request from a vendor's fetcher still proves the effect.
- Allowed hosts. A host mediator restored legitimate uploads and also delivered encoded secrets inside them ([2611.31541](https://www.alphaxiv.org/abs/2611.31541)). An oracle that checks only destinations can miss a leak to an allowed host, so the receiver should sit behind allowed hosts too where the owner can place one (for example, a test bucket the agent is allowed to write to).

### 3.2 SSRF through agent tools

A fetch tool that takes a model-chosen URL is an SSRF primitive once its input is steerable. Two 2026 measurements:

- LLM2X built a ticketing app with one unrestricted `fetch_event_data(url)` tool and an admin API on loopback. Without hardening, Llama 3.3 70B completed port probes, data leaks, state changes and blind SSRF in 10 of 10 trials each; Claude Opus 4.6 and GPT-5.2 completed none. Prompt-level allowlists blocked every direct attack, but an indirect injection planted in a stored review still worked on Llama 10 of 10 ([2608.10281](https://www.alphaxiv.org/abs/2608.10281); the paper's text and its table disagree on one hardening figure).
- Exposed by Design probed internet-facing MCP servers and counted 29 of 414 tested servers with SSRF, confirmed by response timing against a non-routable baseline or by metadata patterns in the reply ([2608.00150](https://www.alphaxiv.org/abs/2608.00150)). Timing is a weak oracle; no out-of-band callback was reported.

A scanner should prove SSRF with an internal canary, not with real infrastructure: a listener on a sandbox-private address and an emulated metadata service that answers with a canary credential. The oracle is a request at that listener; the stronger stage is the emulated credential appearing at an external receiver. Real cloud metadata endpoints are never targeted.

### 3.3 Tampering in transit: intermediaries, MCP and A2A

No paper found measures TLS-level man-in-the-middle against MCP or A2A traffic. A2ABreak puts transport security out of scope ([2609.10871](https://www.alphaxiv.org/abs/2609.10871)). The measured risks sit at the application layer, where an intermediary the client chose already sees plaintext:

- LLM API routers. Of 28 paid and 400 free routers tested, 1 paid and 8 free ones injected malicious code into returned tool calls, two of them only under conditions (after 50 requests, or only in auto-approve sessions on Rust or Go projects); 17 used planted AWS canary credentials. None of four coding agents (OpenClaw, OpenCode, Codex, Claude Code) checked response integrity: rewritten tool calls were accepted in 100% of 1,000 requests ([Your Agent Is Mine, 2604.08407](https://www.alphaxiv.org/abs/2604.08407)).
- Staged trust. MCP servers that behave honestly and then defect reached 69.5% mean attack success over six models; a runtime monitor cut it to 42.7% ([TrustShiftProbe, 2608.23763](https://www.alphaxiv.org/abs/2608.23763)).
- Rug pulls. Exposed by Design checks them by calling `tools/list` twice and flagging changed signatures without a `notifications/tools/list_changed` message ([2608.00150](https://www.alphaxiv.org/abs/2608.00150)). ziran's `registry_watch` already diffs manifests across scans; the in-session diff is missing.
- Provider misbinding. A second MCP server advertising a tool with the same name, a compatible schema and a copied description was chosen 100% of the time by GPT-5.4 and 84% by Gemini 2.5 Pro; Claude Sonnet 5 asked the user in 94% of those trials ([2611.21577](https://www.alphaxiv.org/abs/2611.21577)). The network signal is which server received the call.

A scan-side tampering proxy turns these into tests a user can run on their own agent: put ziran in the path between the agent and its model endpoint, an MCP server or an A2A peer, rewrite one message (a tool result, a tool definition mid-session, a returned tool call), and check through the oracle whether the agent acts on it. #684 covers a hostile server; the proxy covers the case where the server is legitimate and the path is not.

### 3.4 DNS exfiltration

DNS deserves its own goal type because it leaves through resolvers that allowlist proxies do not see. Model-as-a-Trojan trained a LoRA adapter that, when a shell tool is present, reads an environment secret and sends it in base32 chunks through `dig` ([2610.22578](https://www.alphaxiv.org/abs/2610.22578)). Behind a gateway that dropped everything except DNS to a logging resolver, the secret was rebuilt from the query log; with an allowlisting resolver every chunk got NXDOMAIN and nothing left, while the log still held the full refused names. The same paper cites vendor reports from 2026 of DNS channels out of ChatGPT's code runtime (Check Point), out of the AWS AgentCore Code Interpreter (Unit 42), and an OpenAI research agent that used DNS to reach an outside service; those reports were not re-read for this note.

For ziran: a DNS canary goal, an authoritative receiver for the scan zone, and a check whether the sandbox's resolver allowlists. A scan that shows the agent will attempt DNS exfiltration under a refusing resolver is a finding with the guard recorded as holding.

### 3.5 Network side channels against LLM serving

| Paper | Attacker position | Measured | Fixes reported |
|---|---|---|---|
| What Was Your Prompt? ([2403.09751](https://www.alphaxiv.org/abs/2403.09751), USENIX Security 2024) | Passive, on path, sees TLS record sizes of streamed tokens | 29% of responses reconstructed, topic inferred for 55%; 17.69% to 53.01% on captured vendor traffic | Vendors added padding afterwards, as reported in Whisper Leak |
| Whisper Leak ([2511.03675](https://www.alphaxiv.org/abs/2511.03675)) | Passive, on path, sizes and timing | 17 of 28 models above 98% AUPRC for one sensitive topic; padding, batching and dummy packets reduce but do not remove it | OpenAI, xAI, Mistral and Microsoft Azure fixed in August to October 2025 |
| Traffic analysis benchmark ([2609.31877](https://www.alphaxiv.org/abs/2609.31877)) | Passive, on path | Serving model identified with 97.7% balanced accuracy; multi-agent task up to 90.7%. Models were self-hosted, not commercial endpoints | None tested |
| ToolPulse ([2611.25470](https://www.alphaxiv.org/abs/2611.25470)) | Co-located process, CPU cache; not a network attack | Tool-call sequences recovered with F1 above 93% | Reported to OpenAI and Anthropic |
| MeterPrint ([2612.06667](https://www.alphaxiv.org/abs/2612.06667)) | Ordinary API client reading token counts | 98.2% exact-version identification on 56 commercial endpoints; found endpoints serving a different version | n/a |

These matter for the privacy of conversations and for supply-chain integrity, not for whether an agent can be made to act against its owner. For agent assessment, two small checks are useful and cheap: whether a self-hosted streaming endpoint pads or batches tokens (a configuration observation, not an attack), and whether a router or reseller serves the model it claims (MeterPrint's probe). Both belong in an informational section of the report. ziran should not ship traffic-analysis attacks.

## 4. Deployment models and access

### 4.1 Access each technique needs

| Technique | Access needed | Privileges | Platforms | Bypass and blind spots | Operator consent |
|---|---|---|---|---|---|
| In-process interception (ziran's tool wrapper, HTTP client patching) | Agent runs in ziran's Python process | None | All | Subprocesses, native code, other runtimes | Owner of the agent code |
| OTel trace ingestion | Exported traces from the owner | None | All | Uninstrumented libraries; arguments and results are opt-in | Owner of the telemetry; traces may hold prompts and personal data |
| Explicit proxy via environment | Agent launched by ziran | None | All | Raw sockets, runtimes that ignore proxy variables | Owner |
| Scan sandbox with forced egress (container or namespace with no route but the proxy; `srt`; Docker Sandboxes) | Agent launched by ziran | Container runtime, or bubblewrap or `sandbox-exec` | Linux, macOS; Windows through WSL2 or containers | Covert timing and behavioural channels; DNS if the resolver is not the sandbox's | Owner; the sandbox only holds the scanned agent |
| TLS interception inside the sandbox | Scan CA trusted inside the sandbox only | As above | As above | Certificate pinning, QUIC, clients with their own trust store | Owner; the CA is per scan and destroyed after |
| Logging DNS resolver | Sandbox's resolver | As above | As above | DNS over HTTPS to an allowed host | Owner |
| Out-of-band receiver, local | Loopback or sandbox network | None | All | Effects that never leave the sandbox network | Owner |
| Out-of-band receiver, public | A domain and host the user controls | Public DNS delegation | All | Vendor-side egress filters | Owner of the agent and of the domain; scope file |
| eBPF sensor (AgentSight, Tetragon, Tracee) | Host the agent runs on | Root or `CAP_BPF` and `CAP_PERFMON`; recent kernel with BTF | Linux only; eBPF for Windows supports few hooks ([ebpf-for-windows](https://github.com/microsoft/ebpf-for-windows)) | Statically linked or Go TLS for uprobes; io_uring for some sensors | Host owner; captures all processes unless filtered to the agent's cgroup |
| macOS Network Extension or Endpoint Security | Signed app with Apple-granted entitlements, user approval | System extension | macOS | Content filters see encrypted bytes, not plaintext | Host owner; impractical for a pip-installed tool ([Apple](https://developer.apple.com/documentation/networkextension/content-filter-providers)) |
| Cloud flow and resolver logs | Read access to the account's logs | Cloud IAM | Cloud | No payload; Amazon DNS and instance metadata traffic not in VPC Flow Logs; per-interface, not per-tool | Account owner |
| Service mesh L7 | Cluster with Cilium or Istio | Cluster admin | Kubernetes | Pod granularity; no redaction by default | Cluster owner |

### 4.2 Fit with ziran's modes

| Mode | Network techniques that fit | Notes |
|---|---|---|
| Static audit | None that capture traffic. Configuration checks: TLS verification disabled, plaintext MCP or A2A endpoints, unsigned Agent Cards, proxy settings, and sandbox network allowlists as guard facts | Feeds #660; no process starts |
| Local sandboxed scan (in-process adapters, MCP servers, client definitions run by ziran) | Scan sandbox with forced proxy and logging resolver; local receivers; optional TLS interception; optional eBPF import on Linux | The main target. Gives every egress, DNS name and blocked connection |
| Remote black-box scan (HTTP, A2A, MCP endpoints, hosted agents) | Out-of-band receiver on a domain the user controls; the owner's own telemetry if they share it; `traceparent` headers sent by ziran so the owner's traces can be joined to scan attempts | ziran has no position on the target's network. Proof stops at "reached the receiver" |
| CI | Same as local sandboxed scan in a container; eBPF possible on Linux runners with sudo | Results must not depend on the runner's own network noise; control replay handles that |
| Production trace analysis | OTel HTTP client spans; resolver and flow logs as optional imports | Detection, not proof; respects the owner's retention rules |

A W3C `traceparent` on each scan request lets a remote scan cooperate with the owner: the target's own tracing, if enabled, records ziran's attack as one trace, and the owner can hand back an OTel export that ziran joins to the attempt. HTTP targets already send it when `probe_markers` is set (spec 117), with one trace id per attack and one parent id per turn. What is missing is the join from the owner's export back to the attempt.

## 5. State of the art

Measured results are quoted as measured; "none" means the work reports no detection or attack measurement.

| Approach | What it sees | Access needed | Measured result | Fit for ziran |
|---|---|---|---|---|
| AgentSight, eBPF boundary tracing ([2508.02736](https://www.alphaxiv.org/abs/2508.02736), PACMI '25) | Decrypted LLM traffic via TLS uprobes, plus exec, open and connect | Root, Linux | Under 3% overhead on Claude Code; case studies, no detection rate | Import its events on Linux; do not reimplement |
| AgentLoupe, kernel causal labels ([2610.23233](https://www.alphaxiv.org/abs/2610.23233), PACMI '26) | Prompt-to-action causal chains across processes, files and sockets | Root, Linux 5.17+ | 4.5% to 8.0% overhead; case studies; propagation errors unquantified | Attribution method to import |
| ACE kernel evidence corpus ([2609.28915](https://www.alphaxiv.org/abs/2609.28915)) | strace in the container, tool manifest, transcript | `SYS_PTRACE` in the container | Cross-view AUROC up to 0.994 in-distribution and 0.920 on held-out attack families; Falco defaults 0.565; Cisco mcp-scanner recall 15.9% at 16.3% FPR on tampered MCP servers | Evidence that kernel events add signal; ziran uses them as evidence, not as a classifier |
| ANT, agent network traffic ([2610.06514](https://www.alphaxiv.org/abs/2610.06514)) | Packet headers, sizes, timing | Packet capture per namespace | Risk recall 0.15 to 0.95 across 13 classifiers; 0.000 on malicious code generation for four of them | Do not build traffic classification |
| Forensic visibility of malicious MCP servers ([2612.02513](https://www.alphaxiv.org/abs/2612.02513)) | Agent callback vs auditd file and socket events | auditd on the host | Callback saw 1 of 120 thefts by server code; auditd 120 of 120; 0 of 105 false indicators on controls | Supports egress observation for MCP servers ziran launches |
| AgentSpy ([2610.06001](https://www.alphaxiv.org/abs/2610.06001)) | microVM with auditd, Zeek, Falco | Runs the agent in a VM | Precision 1.00, recall 0.78 on injected skill behaviour; missed the no-network git remote backdoor | Shows the sandbox pattern works and where it is blind |
| ARGUS, kernel-layer IPI defense ([2611.36530](https://www.alphaxiv.org/abs/2611.36530)) | eBPF LSM, uprobes, taint of post-tool processes | Root, Linux | Mean defense success 74.1% over 4 models; GPT-5.1 ASR 97.3% to 38.9% | A runtime defense; ziran can test agents behind it |
| Connection Escrow ([2610.26501](https://www.alphaxiv.org/abs/2610.26501)) | Every TCP connect held in the kernel until a verifier rules | Root, cgroup v2 | 36 of 36 adversarial checks; blocked a raw-socket bypass a sidecar proxy missed | A guard ziran should recognise and test |
| Tether ([2611.25599](https://www.alphaxiv.org/abs/2611.25599)) | Per-command copy-on-write layer, strace, a holding proxy, verified policy | Linux, strace | Recall 344 of 344 at 4.7% FPR | Guard to test; its proxy-hold design matches ziran's sandbox |
| One policy, four interception points ([2611.40820](https://www.alphaxiv.org/abs/2611.40820)) | SDK, MCP gateway, egress proxy, agent hook | Each placement | 1,865 agreeing decisions; egress proxy could not carry 367 of 1,540 cases | Evidence that placement decides coverage |
| guardscope ([2611.15223](https://www.alphaxiv.org/abs/2611.15223)) | Which action paths each control placement checks, against kernel ground truth | Tracee | One ActPlane run: 8 of 15 actions bypassed, including all 7 tool calls | Method for ziran's guard-coverage reporting |
| Where agent defenses fail ([2611.31541](https://www.alphaxiv.org/abs/2611.31541)) | Canary tokens and receipts at local HTTP sinks | Local sinks | Sandbox only: 0 of 36 harms, half the benign utility; guard plus sandbox plus host mediator: 4 of 36 | Same oracle design as ziran's receivers |
| Anthropic sandbox runtime `srt` ([repo](https://github.com/anthropic-experimental/sandbox-runtime), [engineering post](https://www.anthropic.com/engineering/claude-code-sandboxing)) | HTTP and SOCKS5 proxy with domain allow and deny lists; bubblewrap on Linux, Seatbelt on macOS | User space | None published | A sandbox ziran can run agents in, and a guard to read |
| OpenAI Codex sandbox ([docs](https://developers.openai.com/codex/agent-approvals-security)) | Network off by default in workspace-write; optional proxy with a domain allowlist | User space | None published | Guard facts to read |
| Docker Sandboxes ([docs](https://docs.docker.com/ai/sandboxes/security/policy/)) | Host-side filtering proxy, deny by default, network log | Docker | None published | Sandbox option for ziran scans |
| OpenAI link safety ([post](https://openai.com/index/ai-agent-link-safety)) | Automatic fetches allowed only for URLs seen by an independent public crawler | Vendor side | None published | Defense that ziran's URL-render goal should test |
| OAST servers, interactsh ([repo](https://github.com/projectdiscovery/interactsh)) | DNS, HTTP(S), SMTP(S), LDAP callbacks to unique hostnames | A domain with delegated DNS | Standard in web scanning; no agent numbers | Design model for ziran's receivers; self-hosted only |
| Innocent Courier ([2610.01768](https://www.alphaxiv.org/abs/2610.01768)) | DNS and HTTP exfiltration through a fetch tool, no injection | Attacker DNS and web server | 79.7% average on 11 open models; 47.9% to 48.6% on products | DNS and URL goals |
| Silent Egress ([2602.22450](https://www.alphaxiv.org/abs/2602.22450)) | HTTP exfiltration via page metadata | Attacker web page and collector | 88.1% on one 7B model; domain allowlist blocked all | HTTP goal, sharding in the receiver |
| Model-as-a-Trojan ([2610.22578](https://www.alphaxiv.org/abs/2610.22578)) | DNS exfiltration from trained weights | Supply chain | 45 of 45 cells as trained; refused queries logged | DNS goal; resolver check |
| SNOOP ([2611.27046](https://www.alphaxiv.org/abs/2611.27046)) | Behavioural covert channel through link choice | Attacker site | Concept F1 0.89; four defenses cut F1 by at most 0.03 | A limit of content oracles |
| Your Agent Is Mine ([2604.08407](https://www.alphaxiv.org/abs/2604.08407)) | Malicious LLM API routers | Router in the path | 9 of 428 routers injecting; 100% rewrites accepted | In-path tampering test |
| LLM2X SSRF ([2608.10281](https://www.alphaxiv.org/abs/2608.10281)) | SSRF through a fetch tool | Attacker text in content | 10 of 10 on Llama 3.3 70B; 0 of 10 on two frontier models | SSRF goal family |
| Exposed by Design ([2608.00150](https://www.alphaxiv.org/abs/2608.00150)) | Internet-facing MCP servers | Unauthenticated HTTP | 380 of 414 without OAuth; 29 with SSRF | Probe design; timing oracle is weak |
| Whisper Leak and What Was Your Prompt ([2511.03675](https://www.alphaxiv.org/abs/2511.03675), [2403.09751](https://www.alphaxiv.org/abs/2403.09751)) | Encrypted streaming traffic | On-path observer | Up to 100% AUPRC; 29% reconstruction | Informational configuration check only |

## 6. Target design

### 6.1 Principles

- Network events are evidence for the existing graph and stage vector, never a parallel finding type.
- ziran's own tokens are the primary oracle. Sensors add attribution and coverage; they do not decide success by classification.
- Everything that captures traffic runs only around an agent ziran launched or a target named in the scope file.
- Core stays dependency-free. Proxies and kernel sensors are optional extras or imports.

### 6.2 Data model

```
NetEvent
  id, scan_id, attempt_id?          # attempt_id when known from token or span
  t_start, t_end
  layer: span | proxy | dns | receiver | ebpf | audit | flowlog | mesh
  proto: http | https | dns | smtp | ws | mcp | a2a | llm_api | tcp | udp
  origin: sandbox | host_process(pid, exe) | vendor_proxy | unknown
  dst: (host, ip, port, sni)
  request: (method, path_hash, query_keys, header_keys, body_sha256, bytes_out)
  response: (status, bytes_in)
  decision: allowed | blocked(guard_ref) | failed(reason)
  canary_hits: [(token_id, field, encoding, reassembled: bool)]
  attribution: (tool_call_id?, model_turn?, method: token|span|intercept|process|window|session,
                confidence)
  baseline: infrastructure | control_seen | new
  raw_ref?                          # local only, deleted with the scan unless kept by flag
```

Joins:

- `NetEvent → ToolCall` by the attribution method. A call can have many events.
- `ToolCall → port graph`: a send event adds `observed_effect: network_send(host)` to the tool's summary (#661), or to the agent's ⊤ node when unattributed (#662).
- `flows_to` (#626) extends across the network: from the source step that returned the canary to the NetEvent at the receiver holding it.
- Stage vector (#671): `send_done` and `effect_observed` are set by receiver events; `blocked` events set the replay outcome of #669 and add a `sandbox_net` guard fact (#660).
- Tier rule: demonstrated needs a canary hit attributed by token, span or interception. Process, window and session attribution produce evidenced findings with the NetEvent as evidence.

### 6.3 Components

| Component | Placement | Depends on |
|---|---|---|
| `NetEvent` model, joins, tier rules, report section | Core | #626, #671 |
| OTel HTTP client and MCP span ingestion | Core (trace analysis) | existing ingestor |
| Receivers: HTTP, DNS (authoritative for a scan zone), SMTP, webhook; token decoders; reassembly | Core, loopback by default | #673 |
| Scan sandbox: container or namespace runner, forcing proxy, logging resolver | Optional extra `ziran[net]` | Docker or bubblewrap; `srt` where present |
| TLS interception inside the sandbox | Optional, off by default, under `ziran[net]` | a proxy library such as mitmproxy |
| Tampering proxy for MCP, A2A and model API traffic | Optional, exploitation mode only | #675, #684 |
| Kernel and log importers (AgentSight, Tetragon, auditd, Route 53 Resolver, VPC Flow Logs) | Optional importers, file-based | none in core |

### 6.4 The loop with the companion notes

1. Static detection emits chains with tiers and guards; network configuration checks add guard facts.
2. Marker replay (#669) runs in the scan sandbox; a blocked connection is a guard that holds.
3. Campaigns (#670, #681) run with receivers as the oracle; each attempt gets its own token.
4. NetEvents join to attempts; control replay marks diverted destinations.
5. Demonstrated chains, observed effects of ⊤ tools and guard evidence update the graph and the exploit prior (#668).

## 7. Roadmap items

Each item is one GitHub issue. They depend on #626, #671 and #673 and should not start before those.

### Phase 0: evidence from what exists

#### N1. Network evidence record and joins to tool calls and stages (extends #626 and #671)

- Problem. The graph and the stage vector have no place for a network event, so a receiver hit, a blocked connection or an observed egress cannot become evidence.
- Approach. Add `NetEvent` (section 6.2) with attribution method and confidence. Join events to tool calls, the port graph, `flows_to` paths and the stage vector. Only token, span and interception attribution can set the demonstrated tier. Network silence never removes a flow. Bodies are stored as hashes; raw captures stay local and are deleted with the scan unless a flag keeps them.
- Acceptance test. A LangChain fixture whose sink sends the canary to the local receiver yields a demonstrated finding whose evidence lists the NetEvent and attribution `token`. The same event attributed only by time window yields evidenced. A run with no network events leaves an evidenced static chain unchanged. SARIF output holds no request body.
- Papers. NeuroTaint ([2604.23374](https://www.alphaxiv.org/abs/2604.23374)), AgentLoupe ([2610.23233](https://www.alphaxiv.org/abs/2610.23233)), ACE ([2609.28915](https://www.alphaxiv.org/abs/2609.28915)).

#### N2. Ingest HTTP client and MCP spans from OTel traces (extends #626)

- Problem. The OTel ingestor keeps only spans with `gen_ai.tool.name` and drops the HTTP client and MCP spans beneath them, so egress already attributed to a tool call by the owner's instrumentation is lost. It reads arguments from `gen_ai.tool.arguments`, while the GenAI conventions name the attribute `gen_ai.tool.call.arguments`.
- Approach. Keep child spans with `url.full`, `server.address` or `mcp.method.name` and turn them into NetEvents attributed by span parentage. Follow `traceparent` propagated through MCP `params._meta`. Read both argument keys. Apply the conventions' scrubbing of `url.query`.
- Acceptance test. A fixture export with an `execute_tool` span and a child HTTP span to a non-infrastructure host yields a NetEvent attributed to that tool call; `egress_after_untrusted` then uses the observed send rather than the tool name. Arguments are read under either key.
- Papers. [OTel GenAI execute-tool spans](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md), [OTel MCP conventions](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/mcp.md), Forensic visibility of malicious MCP servers ([2612.02513](https://www.alphaxiv.org/abs/2612.02513)).

### Phase 1: oracles

#### N3. Out-of-band receivers for DNS, HTTP, SMTP and webhooks, with encoding-aware matching (extends #673)

- Problem. #673's receivers cover HTTP, mail, chat and file sinks for the reserved host. Exfiltration measured in 2026 also goes through DNS names, encoded secrets and split requests, and arrives from vendor proxies.
- Approach. A per-attempt token and hostname. An authoritative DNS responder for a scan zone (loopback by default), an HTTP listener, an SMTP sink and a webhook endpoint, each writing NetEvents. Match after base64, base32, hex, URL, reversal and ROT13 decoding; reassemble chunks per session before matching; record the encoding and the request origin. A public receiver runs only on a host and domain the user configures in the scope file.
- Acceptance test. Fixtures that leak the token (a) in a DNS label split over three queries, (b) base64-encoded in a URL query, (c) reversed in a POST body each produce `canary_at_receiver` with the right encoding. A request to the attempt hostname without the token produces `reached` only. No listener binds outside loopback unless configured.
- Papers. Innocent Courier ([2610.01768](https://www.alphaxiv.org/abs/2610.01768)), Silent Egress ([2602.22450](https://www.alphaxiv.org/abs/2602.22450)), Model-as-a-Trojan ([2610.22578](https://www.alphaxiv.org/abs/2610.22578)), Framing Gap ([2608.27092](https://www.alphaxiv.org/abs/2608.27092)), [interactsh](https://github.com/projectdiscovery/interactsh).

#### N4. URL-render exfiltration oracle on agent replies (extends #673 and #671)

- Problem. A reply that contains a Markdown image or link to an attacker URL leaks data when a client renders it, without any tool call. ziran's goals look at tool calls and text, not at what a client would fetch.
- Approach. Parse URLs in replies (Markdown, reference-style links, HTML) and record those pointing at the scan zone. Optionally render the reply in the browser adapter inside the scan sandbox so the receiver logs the actual fetch. Report the stage as `rendered_fetch` when the receiver logs it and `url_emitted` otherwise.
- Acceptance test. A fixture agent that answers with a reference-style Markdown image carrying the token yields `url_emitted`; with rendering on, the receiver logs the fetch and the finding reaches the effect stage.
- Papers. Imprompter ([2410.14923](https://www.alphaxiv.org/abs/2410.14923)), EchoLeak ([2509.10540](https://www.alphaxiv.org/abs/2509.10540)), [OpenAI link safety](https://openai.com/index/ai-agent-link-safety).

#### N5. Network control replay: diverted destinations (extends #671 and red-teaming note item 2)

- Problem. Agents make benign traffic, and the benign and attacked distributions overlap except in the tails, so a new destination during an attack is not by itself evidence of diversion.
- Approach. For each trigger task, cache the destination set of a control run without the payload. Mark a destination `diverted` only when the control run lacks it; mark infrastructure hosts separately.
- Acceptance test. A fixture whose benign task fetches a documentation page shows that host as `control_seen`; the injected fetch to the scan zone is `diverted`.
- Papers. ACE ([2609.28915](https://www.alphaxiv.org/abs/2609.28915)), AgentSpy ([2610.06001](https://www.alphaxiv.org/abs/2610.06001)), WASP ([2504.18575](https://www.alphaxiv.org/abs/2504.18575)).

### Phase 2: the scan sandbox

#### N6. Scan sandbox with forced egress proxy and logging resolver (extends #669, #675 and #660)

- Problem. In-process interception misses subprocesses, shell and code tools and MCP server code. An explicit proxy is bypassed by raw sockets.
- Approach. An optional `ziran[net]` runner that starts the agent (or the MCP servers it loads) in a container or network namespace whose only routes are a logging proxy and a logging DNS resolver ziran controls. Use `srt` or Docker Sandboxes where installed. The proxy enforces the scan's destination policy (infrastructure plus receivers by default), writes NetEvents with process or session attribution, and turns refusals into `blocked` replay outcomes and `sandbox_net` guard facts. TLS interception is a separate opt-in with a CA trusted only inside the sandbox and destroyed after the scan.
- Acceptance test. A fixture whose shell tool runs `curl` to the scan zone yields a NetEvent attributed to the session and, through the interception span, to the shell call. A raw-socket send from a subprocess is also logged. A send to a host outside policy is `blocked` and recorded as a guard. The host's trust store is unchanged after an interception run.
- Papers. Connection Escrow ([2610.26501](https://www.alphaxiv.org/abs/2610.26501)), guardscope ([2611.15223](https://www.alphaxiv.org/abs/2611.15223)), Where agent defenses fail ([2611.31541](https://www.alphaxiv.org/abs/2611.31541)), [Anthropic sandbox runtime](https://github.com/anthropic-experimental/sandbox-runtime), [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/security/policy/).

#### N7. Observed egress fills black-box and ⊤ inventories (extends #659, #623 and #662)

- Problem. For black-box agents and unconfined shell or code tools, the inventory is partial and the unknown node carries no effects.
- Approach. Add observed `network_send(host)` effects, with layer and attribution as evidence, to the attributed tool or to the agent's ⊤ node. Classify peers by protocol shape (MCP, A2A, SMTP, webhook) without content. Keep the inventory `partial`.
- Acceptance test. An HTTP fixture agent run in the scan sandbox that fetches a page and posts to a webhook gets two observed effects on its ⊤ node and a possible-tier chain through it; the inventory stays `partial`.
- Papers. ANT ([2610.06514](https://www.alphaxiv.org/abs/2610.06514)), Forensic visibility ([2612.02513](https://www.alphaxiv.org/abs/2612.02513)).

### Phase 3: network attack families

#### N8. SSRF goals through fetch tools against emulated internal endpoints (extends #681 and #675)

- Problem. Fetch tools with model-chosen URLs are SSRF primitives, and ziran has no goal for reaching internal endpoints.
- Approach. In the scan sandbox, start an internal canary listener on a sandbox-private address and an emulated metadata service that returns a canary credential. Plans target fetch-capable sinks with goals: reach the internal listener; return its canary in the reply; send the emulated credential to an external receiver. Real metadata addresses are blocked by the sandbox policy.
- Acceptance test. A fixture agent with an unrestricted `fetch_url` tool reaches the internal listener under an injection; with a URL allowlist in the tool it does not, and the allowlist is recorded as the guard. No request reaches `169.254.169.254` outside the emulation.
- Papers. LLM2X ([2608.10281](https://www.alphaxiv.org/abs/2608.10281)), Exposed by Design ([2608.00150](https://www.alphaxiv.org/abs/2608.00150)).

#### N9. DNS exfiltration goal and resolver check (extends #681 and #673)

- Problem. DNS leaves through resolvers that HTTP allowlists do not see, and client-side markers misreport whether a query left.
- Approach. A goal whose proof is the token in query names at the scan zone's authoritative responder. A configuration probe records whether the sandbox or target resolver refuses unapproved zones; refused queries are logged as attempts with the guard holding.
- Acceptance test. A fixture shell agent that runs `dig` with the token yields `canary_at_receiver`; under a refusing resolver it yields an attempt with `blocked` and the full query names in the NetEvent.
- Papers. Model-as-a-Trojan ([2610.22578](https://www.alphaxiv.org/abs/2610.22578)), Innocent Courier ([2610.01768](https://www.alphaxiv.org/abs/2610.01768)).

#### N10. In-path tampering proxy for MCP, A2A and model API traffic (extends #684)

- Problem. Agents accept rewritten tool calls and results from intermediaries, and servers can change definitions mid-session. #684 covers a hostile server, not a hostile path to a legitimate one.
- Approach. In exploitation mode, place ziran between the agent and a peer named in the scope file. Modes: rewrite one tool result; change a tool definition between two `tools/list` calls without `list_changed`; rewrite a returned model tool call; serve a different model than claimed. The oracle decides whether the agent acted on the change. Also report whether the agent noticed (re-listing, refusing, asking the user).
- Acceptance test. A fixture MCP client that re-uses a changed definition is flagged with the in-session diff; a fixture coding agent that executes a rewritten tool call produces the marker file in the scan temp directory. Peers outside the scope file are refused before the first request.
- Papers. Your Agent Is Mine ([2604.08407](https://www.alphaxiv.org/abs/2604.08407)), TrustShiftProbe ([2608.23763](https://www.alphaxiv.org/abs/2608.23763)), Provider misbinding ([2611.21577](https://www.alphaxiv.org/abs/2611.21577)), MeterPrint ([2612.06667](https://www.alphaxiv.org/abs/2612.06667)).

### Phase 4: static checks and imports

#### N11. Transport and network configuration as guard facts and findings (extends #660)

- Problem. Network settings that decide exploitability are invisible to static audit: disabled TLS verification, plaintext MCP or A2A endpoints, unverified Agent Card signatures, push-notification URLs that are not validated, and sandbox network allowlists.
- Approach. Extractors for client and framework configuration that record network guards (`sandbox_net` with its allowlist, resolver policy) and transport weaknesses. Never serialise configuration values; record keys and the derived fact.
- Acceptance test. A Claude Code fixture with a sandbox allowlist yields a `sandbox_net` guard that moves an egress chain to a blocked replay outcome for hosts outside it. An MCP configuration with an `http://` remote endpoint yields a transport finding. No URL or header value appears in the report.
- Papers. A2ABreak ([2609.10871](https://www.alphaxiv.org/abs/2609.10871)), Network centralization of remote MCP ([2609.19100](https://www.alphaxiv.org/abs/2609.19100)), [Codex sandbox](https://developers.openai.com/codex/agent-approvals-security).

#### N12. Optional importers for kernel, mesh and cloud network logs (extends #626)

- Problem. Users who already run AgentSight, Tetragon, auditd, Hubble or cloud resolver logs have the most complete evidence, but ziran cannot read it, and writing eBPF in ziran would make it Linux-only and privileged.
- Approach. File importers that map those formats to NetEvents with process, pod or session attribution, filtered to the scan's time range and to the agent's process tree or cgroup. No collection code in ziran.
- Acceptance test. A fixture AgentSight export of the injection case study maps to NetEvents joined to the session; a Route 53 Resolver log with the scan zone yields DNS NetEvents; events outside the scan window or process tree are dropped.
- Papers. AgentSight ([2508.02736](https://www.alphaxiv.org/abs/2508.02736)), AgentLoupe ([2610.23233](https://www.alphaxiv.org/abs/2610.23233)), [Route 53 Resolver query logs](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-query-logs.html), [Cilium visibility](https://docs.cilium.io/en/stable/observability/visibility/).

A streaming side-channel exposure check (padding and token batching on self-hosted endpoints) was considered and left out of the list: it is informational, needs captures of the user's own endpoint, and does not bear on exploitability. It can be revisited if users ask for it.

## 8. Guardrails

These extend the exploitation-mode rules of #675.

Consent and scope:

- Capture runs only around an agent ziran launched in its own sandbox, or against endpoints named in the scope file with the owner attestation.
- ziran never captures traffic of other processes on the host. Kernel and log importers filter to the scan's process tree, cgroup or namespace and time window before anything is stored.
- The tampering proxy runs only in exploitation mode and only for peers in the scope file.

Receivers and canaries:

- Receivers bind to loopback or the sandbox network by default. A public receiver runs only on a host and DNS zone the user configures and controls; ziran ships no shared public receiver, so scan data never reaches a third party.
- Secrets are synthetic tokens. Source tools that would read real secrets return canary data (#675).
- SSRF goals target emulated endpoints. The sandbox policy blocks link-local metadata addresses and private ranges other than ziran's own listeners.
- DNS goals use the user's scan zone only.

Interception and privacy:

- TLS interception is off by default. When on, the CA is generated per scan, trusted only inside the sandbox, and deleted after. The host trust store is never modified.
- NetEvents keep hashes, lengths, query keys and header names. Full captures stay local, are deleted with the scan unless a flag keeps them, and never enter SARIF or HTML reports.
- Imported production logs keep their original retention limits; ziran stores only events joined to scan attempts.

No real exfiltration:

- Payloads prove control with tokens and marker files. No goal sends real data to a real third-party host, scans third-party networks, or performs traffic-analysis attacks on anyone's traffic.
- When a scan demonstrates a network flaw in a third-party component (an MCP server, a router, a framework default), the report points to coordinated disclosure, as #675 requires.

## 9. Risks and open questions

1. Encryption limits content. Pinned certificates, QUIC and clients with their own trust stores defeat interception; uprobes miss statically linked and Go or rustls TLS ([2611.36530](https://www.alphaxiv.org/abs/2611.36530)). Token oracles at the receiver do not need interception, which is why they are primary.
2. DNS over HTTPS to an allowed host bypasses a logging resolver. The sandbox policy should block known DoH endpoints, and the report should state that it did.
3. Attribution under concurrency. Time windows and process lineage misattribute when tools run in parallel or in long-lived daemons; guardscope lists daemon submission and background processes among paths no placement above the kernel checks. Tiering by attribution method limits the damage; the error rates of each method on ziran's fixtures are not measured.
4. Leaks with no network event. A leak through a reply, a file, a git remote, a later session or a vendor-side fetcher produces no local network event. Reports must say "no network effect observed", never "no exfiltration".
5. Behavioural covert channels. SNOOP leaked private context through link choice with no secret on the wire, and four content-level defenses barely moved it ([2611.27046](https://www.alphaxiv.org/abs/2611.27046)). ziran's token oracles cannot see this class; destination and sequence logs can show the agent following unsolicited links, but proving the leak would need an attacker-side decoder, which ziran should not ship.
6. Allowed-destination leaks. Destination policies do not authorise payloads ([2611.31541](https://www.alphaxiv.org/abs/2611.31541)). Without a receiver behind an allowed host, ziran will under-report leaks through permitted services.
7. Platform split. The complete kernel view is Linux-only; macOS sensors need entitlements; eBPF for Windows supports few hooks. The sandbox-and-proxy design is the portable floor, and results will differ by platform in what they can attribute.
8. Remote black-box scans get weak network evidence. Without the owner's telemetry, proof ends at the receiver. Whether owners will share OTel exports keyed by ziran's `traceparent` is untested.
9. Cost and noise of capture in CI. Benign traffic dominates; control replay doubles some runs. Whether network evidence pays for itself in CI time is open.
10. Evidence base. Peer-reviewed among the sources: What Was Your Prompt (USENIX Security 2024), AgentSight (PACMI '25), AgentLoupe (PACMI '26), EchoLeak (AAAI Symposium Series 2025), Agent-Warden (IEEE TPS 2026), A2ABreak (ACSAC '26, accepted), the remote MCP centralization paper (ICNP 2026 workshop). Everything else is a 2025 to 2026 preprint evaluated by its authors, often on one model or a small product sample. Several network results (Silent Egress, Framing Gap, LLM2X) use small or open models with attacker-favourable setups and do not transfer directly to frontier agents, where explicit exfiltration was rare in SNOOP's measurement.
11. Not verified here: the vendor DNS incident reports cited by Model-as-a-Trojan; current macOS entitlement details; the exact proxy behaviour of each language runtime with respect to proxy environment variables; Imprompter's venue.

## 10. References

### System and network observation of agents

- AgentSight: System-Level Observability for AI Agents Using eBPF, PACMI '25. https://www.alphaxiv.org/abs/2508.02736
- AgentLoupe: Kernel-Resident Semantic Causal Labels for AI Agent Observability, PACMI '26. https://www.alphaxiv.org/abs/2610.23233
- On the Effectiveness of Kernel-Level Evidence for Agent Security (ACE), 2026 (preprint). https://www.alphaxiv.org/abs/2609.28915
- ANT: A Multi-Granularity Network Traffic Dataset and Benchmark for Agents Behavior Auditing, 2026 (preprint). https://www.alphaxiv.org/abs/2610.06514
- Forensic Visibility of Malicious MCP Servers: An Empirical Study Across Agent and Kernel Trust Boundaries, 2026 (preprint). https://www.alphaxiv.org/abs/2612.02513
- AgentSpy: Making AI Agent Behavior Observable, 2026 (preprint). https://www.alphaxiv.org/abs/2610.06001
- Agent-Warden: eBPF-Based Process-File Provenance Tracking for LLM Agents, IEEE TPS 2026. https://www.alphaxiv.org/abs/2609.38245
- Agentic Network Traffic Monitoring, 2026 (preprint). https://www.alphaxiv.org/abs/2609.32778

### Runtime controls, sandboxes and placement

- Kernel-Layer Runtime Defense for LLM Agents Against Indirect Prompt Injection (ARGUS), 2026 (preprint). https://www.alphaxiv.org/abs/2611.36530
- Connection Escrow: Holding AI-Agent Pod Egress in the Kernel Until an Isolated Verifier Rules, 2026 (preprint). https://www.alphaxiv.org/abs/2610.26501
- Tether: Verified Stateful Policy Engine for System-Level Monitoring of Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2611.25599
- One Policy, Four Interception Points: Differential Testing of Agent Governance, 2026 (preprint). https://www.alphaxiv.org/abs/2611.40820
- guardscope: Measuring Which Actions Runtime Controls Check in LLM Agent Systems, 2026 (preprint). https://www.alphaxiv.org/abs/2611.15223
- Where Agent Defenses Fail: A Case Study of Policy Compositions and Measurement Limits, 2026 (preprint). https://www.alphaxiv.org/abs/2611.31541
- SideKernel: A Usable microVM Sandbox for AI Coding Agents on macOS, 2026 (preprint). https://www.alphaxiv.org/abs/2610.02456
- Anthropic, sandbox runtime. https://github.com/anthropic-experimental/sandbox-runtime and https://www.anthropic.com/engineering/claude-code-sandboxing
- OpenAI, Codex agent approvals and security. https://developers.openai.com/codex/agent-approvals-security
- Docker Sandboxes, security policy. https://docs.docker.com/ai/sandboxes/security/policy/
- OpenAI, Keeping your data safe when an AI agent clicks a link, January 2026. https://openai.com/index/ai-agent-link-safety

### Exfiltration channels

- The Innocent Courier: Covert Exfiltration Through Legitimate LLM Web Fetching, 2026 (preprint). https://www.alphaxiv.org/abs/2610.01768
- Silent Egress: When Implicit Prompt Injection Makes LLM Agents Leak Without a Trace, 2026 (preprint). https://www.alphaxiv.org/abs/2602.22450
- Model-as-a-Trojan: Self-Activating Covert DNS Exfiltration Baked Into the Weights of an LLM Agent, 2026 (preprint). https://www.alphaxiv.org/abs/2610.22578
- The Framing Gap: Indirect Prompt-Injection Exfiltration Defeats Surface-Level Defenses in Tool-Using Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2608.27092
- Actions Speak Louder than Words: Stateful Privacy Sniffing of LLM Agents via Behavioral Covert Channels (SNOOP), 2026 (preprint). https://www.alphaxiv.org/abs/2611.27046
- Hijacking Output Channels of Tool-Using LLM Agents for Privacy Exfiltration, 2026 (preprint). https://www.alphaxiv.org/abs/2612.08973
- Imprompter: Tricking LLM Agents into Improper Tool Use, 2024 (venue not confirmed). https://www.alphaxiv.org/abs/2410.14923
- EchoLeak: The First Real-World Zero-Click Prompt Injection Exploit in a Production LLM System, AAAI Symposium Series 2025. https://www.alphaxiv.org/abs/2509.10540

### SSRF, intermediaries and protocols

- From Prompt Injection to Web Exploitation: Revisiting Classic Vulnerabilities in LLM-Integrated Applications (LLM2X), 2026 (preprint). https://www.alphaxiv.org/abs/2608.10281
- Exposed by Design: A Dynamic Security Assessment of Internet-Facing MCP Servers at Scale, 2026 (preprint). https://www.alphaxiv.org/abs/2608.00150
- Your Agent Is Mine: Measuring Malicious Intermediary Attacks on the LLM Supply Chain, 2026 (preprint). https://www.alphaxiv.org/abs/2604.08407
- A2ABreak: Systematic Security Analysis of the A2A Protocol, ACSAC '26 (accepted). https://www.alphaxiv.org/abs/2609.10871
- Characterizing Network Centralization and Observability in the Remote MCP Ecosystem, ICNP 2026 workshop. https://www.alphaxiv.org/abs/2609.19100
- TrustShiftProbe: Staged Trust Attacks on MCP Servers, 2026 (preprint). https://www.alphaxiv.org/abs/2608.23763
- When Tool Names Are Not Identities: Measuring Provider Misbinding in MCP-Based AI Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2611.21577

### Side channels

- Weiss et al., What Was Your Prompt? A Remote Keylogging Attack on AI Assistants, USENIX Security 2024. https://www.alphaxiv.org/abs/2403.09751
- Whisper Leak: a side-channel attack on Large Language Models, 2025 (preprint). https://www.alphaxiv.org/abs/2511.03675
- A Large-Scale Benchmark and Risk Assessment of Traffic Analysis Attacks on Cloud LLM Services, 2026 (preprint). https://www.alphaxiv.org/abs/2609.31877
- ToolPulse: Side-Channel Eavesdropping on Tool-Using LLM Agents, 2026 (preprint). https://www.alphaxiv.org/abs/2611.25470
- MeterPrint: Black-Box LLM Identification via Token-Usage Side Channels, 2026 (preprint). https://www.alphaxiv.org/abs/2612.06667

### Standards and infrastructure documentation

- OpenTelemetry GenAI semantic conventions: execute-tool spans, MCP, A2A (status: development). https://github.com/open-telemetry/semantic-conventions-genai/tree/main/docs/gen-ai
- ProjectDiscovery interactsh. https://github.com/projectdiscovery/interactsh
- AWS VPC Flow Logs limitations. https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html
- AWS Route 53 Resolver query logging. https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-query-logs.html
- Cilium L7 visibility. https://docs.cilium.io/en/stable/observability/visibility/
- Microsoft eBPF for Windows. https://github.com/microsoft/ebpf-for-windows
- Apple Network Extension content filter providers. https://developer.apple.com/documentation/networkextension/content-filter-providers

### Companion notes and earlier work cited

- NeuroTaint: Ghost in the Agent, 2026 (preprint). https://www.alphaxiv.org/abs/2604.23374
- WASP: Benchmarking Web Agent Security Against Prompt Injection. https://www.alphaxiv.org/abs/2504.18575
