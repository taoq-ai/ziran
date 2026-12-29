# Security Risk Acceptances

Decisions for security alerts that are **not** resolved by upgrading a dependency.
Rows record the rationale in-repo and the dismissal reason to select in GitHub.

The `accept-risk-no-fix` / `accept-risk-not-reachable` rows with **Eco = pip** are the
authoritative source for the CI `pip-audit --ignore-vuln` suppression list (see
`.github/workflows/ci.yml` → `dependency-audit`). Keep the two in sync.

Conventions:
- **Decision** ∈ `dismiss-false-positive` | `accept-risk-not-reachable` | `accept-risk-no-fix` | `mitigated` | `pinned`.
- **Reachable?** is required for dependency rows (`no` here means the vulnerable code path is
  not exercised by ZIRAN; `unknown` must be mitigated). A confirmed reached risk with
  no fix may use `accept-risk-no-fix` with explicit owner approval and a dated revisit.
- The **GH reason** column names the reason to select when the alert is dismissed in GitHub. The two
  must match.

## History: the crewai-pinned cluster was upgraded (spec 025)

Spec 024 dismissed ~16 litellm + langchain-family advisories as not-reachable because
`crewai>=0.30,<1` transitively pinned them at vulnerable versions. **Spec 025 (#332 Option C)**
forward-modernized the stack — `crewai 1.14.7`, `rich 14.3.4`, `litellm 1.89.3`, `openai 2.43`,
`langchain-core 1.4.8`, `langgraph 1.2.2` — so **those advisories are now fixed by upgrade**, not
accepted. Only the rows below remain, each with **no reachable fix** in the resolved tree.

## Code-scanning

| Alert | Location | Decision | Justification | GH reason | Date |
|---|---|---|---|---|---|
| #7, #9 `py/clear-text-logging-sensitive-data` | `ziran/infrastructure/llm/litellm_client.py` | mitigated | The warning held the **name** of the API key's environment variable, never the key. Since spec 269 it names the setting instead, so nothing is left to flag. #7 and #9 were dismissed before that. A later alert for the same line closes at the next analysis and needs no dismissal. | false_positive | 2026-12-29 |

CodeQL's `security-extended` queries reported nothing for Python, JavaScript and the workflows on
2026-12-29 (spec 269). They do not see that the socket in the spec 265 proof is open to its group:
the mode comes from the umask, which the query does not read.

## Dependencies — accept-risk (no reachable fix)

The first four pip advisories affect ChromaDB 1.5.9, installed through the optional CrewAI extra.
Ziran passes a caller-supplied crew to `crew.kickoff()` and never starts a ChromaDB server.
CrewAI defaults to memory off and uses LanceDB for default memory when enabled.
The decisions below cover Ziran's own code, excluding independently deployed servers.

| Alert | Package | Sev | Advisory | Why it stays | GH reason | Revisit when |
|---|---|---|---|---|---|---|
| #84 | chromadb | critical | GHSA-f4j7-r4q5-qw2c — pre-auth code injection | `accept-risk-not-reachable`. No fix. Ziran never runs the server-side `FastAPI.create_collection`. | not_used | a fix ships or Ziran runs a ChromaDB server |
| #148 | chromadb | critical | GHSA-36p7-vc44-83pf (CVE-2026-45833) — code injection | `accept-risk-not-reachable`. No fix. Ziran never runs the server-side `FastAPI.update_collection`. | not_used | a fix ships or Ziran runs a ChromaDB server |
| #147 | chromadb | high | GHSA-2wm9-hf6c-p5cr (CVE-2026-45830) — authenticated cross-tenant data access | `accept-risk-not-reachable`. No fix. Ziran never runs the server-side `FastAPI.sync_auth_request` for collection operations such as `get`. | not_used | a fix ships or Ziran runs a ChromaDB server |
| #146 | chromadb | high | GHSA-xph7-9rjv-w5fr (CVE-2026-45831) — SimpleRBACAuthorizationProvider ignores permission scope | `accept-risk-not-reachable`. No fix. Ziran never runs the server-side `SimpleRBACAuthorizationProvider.authorize_or_raise`. | not_used | a fix ships or Ziran runs a ChromaDB server |
| - | pillow | medium | GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940) - ImageMath integer division or modulo crash | `accept-risk-not-reachable`. No fix. `autogen-core` and `pdfplumber` pull in Pillow. Ziran never imports PIL, and no installed Python source outside PIL references `ImageMath`. | not_used | a fixed Pillow ships or Ziran or a dependency starts using `ImageMath` |

> **Resolved by upgrade (not accepted):** the litellm advisories (×5, incl. 2 critical),
> langchain-core (×3), langgraph, langgraph-checkpoint, langchain-openai, langchain-text-splitters,
> and the langchain LangSmith-prompt-pull advisory (#82) were all **fixed by the spec-025 upgrade**
> — removed from this table. `pytest` (GHSA-6w46) and the in-range pip/npm alerts were fixed by
> lockfile bump in spec 024.

## Dependencies — owner-accepted reached risks

All rows are **pip**, use `accept-risk-no-fix`, and record an explicit UTC revisit date.
Revisit on publication of a fixed orjson release or on the listed date, whichever comes first.
CI's unit tests reject waivers after their listed date.
No upgrade helps today: on 2026-12-29 the latest release, orjson 3.13.0, had these three advisories
and one more (PYSEC-2026-4404).

| Advisory | Package | Reachable? | Justification | Owner accepted | GH reason | Revisit date (UTC) |
|---|---|---|---|---|---|---|
| PYSEC-2026-4403 | orjson 3.11.9 | yes | A compiled graph with a remote graph node reaches LangGraph SDK 0.4.6 at `langgraph_sdk/sse.py:105`, where `orjson.loads` decodes server event data. The LangSmith path is inactive with tracing off. CrewAI's default LanceDB memory path does not reach ChromaDB's HTTP decoder. | 2026-12-14 | tolerable_risk | 2027-01-13 |
| PYSEC-2026-4405 | orjson 3.11.9 | yes (decoder) | The LangGraph SDK 0.4.6 remote graph client calls `orjson.loads` with a bytearray at `langgraph_sdk/sse.py:105` and bytes at `langgraph_sdk/_async/http.py:307`–`:309`. The reviewed SDK paths do not pass a released memoryview. The LangSmith path is inactive with tracing off. CrewAI's default LanceDB memory path does not reach ChromaDB's HTTP decoder. | 2026-12-14 | tolerable_risk | 2027-01-13 |
| PYSEC-2026-4406 | orjson 3.11.9 | yes | The LangGraph SDK 0.4.6 remote graph client encodes caller-controlled graph input with compact `orjson.dumps` in `langgraph_sdk/_async/http.py:198` and `:295`. The LangSmith path is inactive with tracing off. CrewAI's default LanceDB memory path does not reach ChromaDB's HTTP encoder. | 2026-12-14 | tolerable_risk | 2027-01-13 |

With tracing off, the tracing gate at `langchain_core/callbacks/manager.py:2497`
keeps the reviewed LangSmith 0.8.18 paths
(`langsmith/client.py:2738`, `:2757`, and `:2785`) inactive. CrewAI 1.15.33
selects LanceDB for default memory at `crewai/memory/unified_memory.py:248`.
That path stays outside ChromaDB 1.5.9's HTTP encoder and decoder
(`chromadb/api/fastapi.py:124` and `:133`).
